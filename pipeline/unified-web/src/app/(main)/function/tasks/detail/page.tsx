"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArchiveIcon, ArrowLeftIcon, BrainIcon, CheckIcon, CircleAlertIcon, Loader2Icon, MessageSquareIcon, PauseIcon, PlayIcon, TerminalIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import type { LLMProfile, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { ChecklistTab } from "./_tabs/checklist-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CredentialsTab } from "./_tabs/credentials-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GovernanceTab } from "./_tabs/governance-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { FilesTab } from "./_tabs/files-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { ScreenshotsTab } from "./_tabs/screenshots-tab";
import { SearchesTab } from "./_tabs/searches-tab";
import { SessionsTab } from "./_tabs/sessions-tab";
import { VectorStoreTab } from "./_tabs/vector-store-tab";

type MainTab =
  | "sessions"
  | "overview"
  | "findings"
  | "scope"
  | "governance"
  | "searches"
  | "vector_store"
  | "files"
  | "screenshots"
  | "report";
type OverviewSub = "summary" | "graph" | "coverage" | "broadcast";
type FindingsSub = "findings" | "retests" | "checklist";
type ScopeSub = "assets" | "credentials";
type GovernanceSub = "governance" | "intercept";

const TABS: { value: MainTab; label: string }[] = [
  { value: "sessions", label: "Sessions" },
  { value: "overview", label: "Overview & Graphs" },
  { value: "findings", label: "Findings & Retests" },
  { value: "scope", label: "Scope & Auth" },
  { value: "governance", label: "Governance & Safety" },
  { value: "searches", label: "Searches" },
  { value: "vector_store", label: "Vector Store" },
  { value: "files", label: "Files" },
  { value: "screenshots", label: "Screenshots" },
  { value: "report", label: "Report" },
];

function resolveInitialTabs(raw: string): {
  main: MainTab;
  overviewSub?: OverviewSub;
  findingsSub?: FindingsSub;
  scopeSub?: ScopeSub;
  governanceSub?: GovernanceSub;
} {
  switch (raw) {
    case "sessions":
      return { main: "sessions" };
    case "overview":
    case "summary":
      return { main: "overview", overviewSub: "summary" };
    case "graph":
      return { main: "overview", overviewSub: "graph" };
    case "coverage":
      return { main: "overview", overviewSub: "coverage" };
    case "broadcast":
      return { main: "overview", overviewSub: "broadcast" };
    case "findings":
      return { main: "findings", findingsSub: "findings" };
    case "retests":
      return { main: "findings", findingsSub: "retests" };
    case "checklist":
    case "compliance":
      return { main: "findings", findingsSub: "checklist" };
    case "scope":
    case "assets":
      return { main: "scope", scopeSub: "assets" };
    case "credentials":
      return { main: "scope", scopeSub: "credentials" };
    case "governance":
      return { main: "governance", governanceSub: "governance" };
    case "intercept":
      return { main: "governance", governanceSub: "intercept" };
    case "searches":
      return { main: "searches" };
    case "vector_store":
    case "vector-store":
    case "memory":
      return { main: "vector_store" };
    case "files":
      return { main: "files" };
    case "screenshots":
      return { main: "screenshots" };
    case "report":
      return { main: "report" };
    default:
      return { main: "sessions" };
  }
}

function SubViewBar<T extends string>({
  items,
  value,
  onChange,
}: {
  items: { value: T; label: string; badge?: number }[];
  value: T;
  onChange: (next: T) => void;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-1.5 border-b pb-3">
      {items.map((item) => {
        const active = item.value === value;
        return (
          <button
            key={item.value}
            type="button"
            onClick={() => onChange(item.value)}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-medium text-xs transition-colors",
              active
                ? "border-foreground bg-foreground text-background shadow-xs"
                : "border-border bg-card/60 text-muted-foreground hover:border-foreground/40 hover:text-foreground",
            )}
          >
            <span>{item.label}</span>
            {item.badge !== undefined && item.badge > 0 && (
              <span
                className={cn(
                  "inline-flex h-4 min-w-[16px] items-center justify-center rounded-full px-1 font-mono text-[10px] font-semibold leading-none",
                  active ? "bg-background text-foreground" : "bg-amber-500 text-white",
                )}
              >
                {item.badge > 99 ? "99+" : item.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? "Configuration chain exhausted"
    : (activeProfile?.name ?? (activeID ? `Config #${activeID}` : "Follow default config"));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? `${backupCount} backups` : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = "Changes to the order or the current config take effect from the next LLM call.";
  if (terminal) editorDescription = "The task has ended; changes only affect subsequent main agent conversations.";
  let saveLabel = "Save";
  if (exhausted) saveLabel = "Save and reset";
  if (saving) saveLabel = "Saving";

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? `LLM configs updated and ${result.reopened_intents} quota-blocked intents reopened`
            : "LLM configs updated",
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error("Update failed: " + (error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label="View or switch the task LLM config"
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>Task LLM config chain</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>Configuration chain quota exhausted</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ?? "All selected configs were judged to be out of quota. Saving the chain resets the failure state."}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            Close
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const urlTab = searchParams.get("tab") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const initial = React.useMemo(() => resolveInitialTabs(urlTab), [urlTab]);
  const [tab, setTab] = React.useState<MainTab>(() => initial.main);
  const [overviewSub, setOverviewSub] = React.useState<OverviewSub>(() => initial.overviewSub ?? "summary");
  const [findingsSub, setFindingsSub] = React.useState<FindingsSub>(() => initial.findingsSub ?? "findings");
  const [scopeSub, setScopeSub] = React.useState<ScopeSub>(() => initial.scopeSub ?? "assets");
  const [governanceSub, setGovernanceSub] = React.useState<GovernanceSub>(() => initial.governanceSub ?? "governance");
  React.useEffect(() => {
    if (!urlTab) return;
    const resolved = resolveInitialTabs(urlTab);
    setTab(resolved.main);
    if (resolved.overviewSub) setOverviewSub(resolved.overviewSub);
    if (resolved.findingsSub) setFindingsSub(resolved.findingsSub);
    if (resolved.scopeSub) setScopeSub(resolved.scopeSub);
    if (resolved.governanceSub) setGovernanceSub(resolved.governanceSub);
  }, [urlTab]);
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [reportJobActive, setReportJobActive] = React.useState<{ completed_sections: number; total_sections: number } | null>(null);
  const [screenshotCount, setScreenshotCount] = React.useState<number>(0);
  const [searchCount, setSearchCount] = React.useState<number>(0);
  const [vectorCount, setVectorCount] = React.useState<number>(0);
  const [fileCount, setFileCount] = React.useState<number>(0);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [switchingChat, setSwitchingChat] = React.useState(false);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .interceptTask(id)
        .then((rows) => {
          if (alive) setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
        })
        .catch(() => {
          // Polling is best-effort; the next interval retries automatically.
        });
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [id]);

  // Track background Report Studio job across tab switches so user sees live progress on the Report tab badge.
  React.useEffect(() => {
    if (!id) return;
    let alive = true;
    const pollReportJob = () => {
      fetch(`/model-studio-api/reports/jobs?task_id=${encodeURIComponent(id)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .then((res: { active_job?: { completed_sections?: number; total_sections?: number } | null } | null) => {
          if (!alive) return;
          if (res?.active_job) {
            setReportJobActive({
              completed_sections: Number(res.active_job.completed_sections ?? 0),
              total_sections: Number(res.active_job.total_sections ?? 0),
            });
          } else {
            setReportJobActive(null);
          }
        })
        .catch(() => { });
    };
    pollReportJob();
    const timer = setInterval(pollReportJob, 4000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [id]);

  // Fetch per-task observability badge counts (Screenshots, Searches, Vector Store, Files).
  React.useEffect(() => {
    if (!id) return;
    let alive = true;
    Promise.all([
      fetch(`/model-studio-api/screenshots?task_id=${encodeURIComponent(id)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
      fetch(`/model-studio-api/observability/searches?task_id=${encodeURIComponent(id)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
      fetch(`/model-studio-api/observability/vector-store?task_id=${encodeURIComponent(id)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
      fetch(`/model-studio-api/observability/files?task_id=${encodeURIComponent(id)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
    ]).then(([shotRes, srchRes, vecRes, fileRes]) => {
      if (!alive) return;
      if (shotRes?.ok) setScreenshotCount(Number(shotRes.total ?? 0));
      if (srchRes?.ok) setSearchCount(Number(srchRes.total ?? 0));
      if (vecRes?.ok) setVectorCount(Number(vecRes.summary?.total_playbooks ?? 0));
      if (fileRes?.ok) setFileCount(Number(fileRes.total ?? 0));
    });
    return () => {
      alive = false;
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [load]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? "Exploration paused" : "Exploration resumed");
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("Task queued for archiving");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`Archive failed: ${(error as Error).message}`);
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `Task ${id} was deleted, archived, or does not exist` : "Loading…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> Back to task list
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "Queued tasks must be paused first" : "Running tasks must be paused first";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `The task is directly inherited by unarchived task #${task.archive_blocked_by_task_id}; archive the dependent task first`;
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = "Pause";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "Completed" : "Ended";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "Resume";
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "Archive task" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as MainTab)} className="flex h-full min-h-0 flex-1 flex-col gap-0 overflow-hidden">
      {/* Top fixed area */}
      <header className="z-10 flex shrink-0 flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate text-sm font-semibold" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <Button
            size="sm"
            variant="outline"
            disabled={switchingChat}
            onClick={() => {
              setSwitchingChat(true);
              void api
                .ensureTaskChat(task.id)
                .then((res) => router.push(`/chat?c=${res.conversation_id}`))
                .catch((e) => toast.error("Failed to open Graph Chat: " + (e as Error).message))
                .finally(() => setSwitchingChat(false));
            }}
            title="Switch to Graph Chat (/chat) linked to this task"
          >
            <MessageSquareIcon data-icon="inline-start" />
            <span className="hidden md:inline">Graph Chat</span>
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              void api
                .setSharedContext({
                  task_id: Number(task.id),
                  target: task.name || task.description,
                  source: "task_detail",
                })
                .catch(() => { })
                .finally(() => router.push("/ai"));
            }}
            title="Switch to Deep Agent IDE (/ai) sharing this task"
          >
            <TerminalIcon data-icon="inline-start" />
            <span className="hidden md:inline">Deep Agent IDE</span>
          </Button>
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Archive task #{task.id}?</AlertDialogTitle>
                  <AlertDialogDescription>
                    The task graph, related records, exclusive assets and traffic, working files, and LLM
                    history will be compressed into cold storage. Once archiving completes, restore it from the "Archived" tab of the task list.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>Confirm archive</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>
        <p className="truncate text-xs text-muted-foreground">{task.goal}</p>
        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {TABS.map((t) => (
              <TabsTrigger key={t.value} value={t.value}>
                {t.label}
                {t.value === "governance" && interceptPendingCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
                {t.value === "searches" && searchCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-muted-foreground/20 px-1 font-mono text-[10px] font-semibold leading-none text-foreground">
                    {searchCount > 99 ? "99+" : searchCount}
                  </span>
                )}
                {t.value === "vector_store" && vectorCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-muted-foreground/20 px-1 font-mono text-[10px] font-semibold leading-none text-foreground">
                    {vectorCount > 99 ? "99+" : vectorCount}
                  </span>
                )}
                {t.value === "files" && fileCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-muted-foreground/20 px-1 font-mono text-[10px] font-semibold leading-none text-foreground">
                    {fileCount > 99 ? "99+" : fileCount}
                  </span>
                )}
                {t.value === "screenshots" && screenshotCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-muted-foreground/20 px-1 font-mono text-[10px] font-semibold leading-none text-foreground">
                    {screenshotCount > 99 ? "99+" : screenshotCount}
                  </span>
                )}
                {t.value === "report" && reportJobActive && (
                  <span className="ml-1.5 inline-flex items-center gap-1 rounded-full bg-foreground px-1.5 py-0.5 font-mono text-[10px] leading-none text-background">
                    <Loader2Icon className="size-2.5 animate-spin" />
                    {reportJobActive.total_sections > 0
                      ? `${reportJobActive.completed_sections}/${reportJobActive.total_sections}`
                      : "…"}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div
        className={cn(
          "min-h-0 flex-1 p-4 lg:p-6",
          ["sessions", "searches", "vector_store", "files", "screenshots"].includes(tab)
            ? "flex flex-col overflow-hidden"
            : "overflow-y-auto overscroll-contain",
        )}
      >
        <TabsContent value="sessions" className="mt-0 flex h-full min-h-0 flex-1 flex-col overflow-hidden">
          <SessionsTab taskId={id} taskPaused={task?.status === "paused"} />
        </TabsContent>

        <TabsContent value="overview" className="mt-0">
          <SubViewBar
            value={overviewSub}
            onChange={setOverviewSub}
            items={[
              { value: "summary", label: "Summary" },
              { value: "graph", label: "Exploration Graph" },
              { value: "coverage", label: "Asset Coverage" },
              { value: "broadcast", label: "Broadcast Timeline" },
            ]}
          />
          {overviewSub === "summary" && <OverviewTab taskId={id} />}
          {overviewSub === "graph" && <GraphTab taskId={id} />}
          {overviewSub === "coverage" && (
            <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
          )}
          {overviewSub === "broadcast" && <BroadcastTab taskId={id} />}
        </TabsContent>

        <TabsContent value="findings" className="mt-0">
          <SubViewBar
            value={findingsSub}
            onChange={setFindingsSub}
            items={[
              { value: "findings", label: "Findings" },
              { value: "retests", label: "Retests & Verification" },
              { value: "checklist", label: "Compliance Checklist" },
            ]}
          />
          {findingsSub === "findings" && <FindingsTab taskId={id} />}
          {findingsSub === "retests" && <RetestsTab key={id} taskId={id} />}
          {findingsSub === "checklist" && <ChecklistTab key={id} taskId={id} />}
        </TabsContent>

        <TabsContent value="scope" className="mt-0">
          <SubViewBar
            value={scopeSub}
            onChange={setScopeSub}
            items={[
              { value: "assets", label: "Test Assets & Scope" },
              { value: "credentials", label: "Credentials & Target Auth" },
            ]}
          />
          {scopeSub === "assets" && <AssetsTab taskId={id} />}
          {scopeSub === "credentials" && <CredentialsTab taskId={id} />}
        </TabsContent>

        <TabsContent value="governance" className="mt-0">
          <SubViewBar
            value={governanceSub}
            onChange={setGovernanceSub}
            items={[
              { value: "governance", label: "Governance, Docs & Egress" },
              { value: "intercept", label: "Interception Approvals", badge: interceptPendingCount },
            ]}
          />
          {governanceSub === "governance" && <GovernanceTab taskId={id} onOpenReport={() => setTab("report")} />}
          {governanceSub === "intercept" && <InterceptTab taskId={id} />}
        </TabsContent>

        <TabsContent value="searches" className="mt-0 flex h-full min-h-0 flex-1 flex-col overflow-hidden">
          <SearchesTab taskId={id} taskRunning={!terminal} onCountChange={setSearchCount} />
        </TabsContent>

        <TabsContent value="vector_store" className="mt-0 flex h-full min-h-0 flex-1 flex-col overflow-hidden">
          <VectorStoreTab taskId={id} onCountChange={setVectorCount} />
        </TabsContent>

        <TabsContent value="files" className="mt-0 flex h-full min-h-0 flex-1 flex-col overflow-hidden">
          <FilesTab taskId={id} onCountChange={setFileCount} />
        </TabsContent>

        <TabsContent value="screenshots" className="mt-0 flex h-full min-h-0 flex-1 flex-col overflow-hidden">
          <ScreenshotsTab
            taskId={id}
            taskRunning={!terminal}
            onCountChange={setScreenshotCount}
          />
        </TabsContent>

        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
