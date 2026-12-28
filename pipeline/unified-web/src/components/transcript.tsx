"use client";

import * as React from "react";
import {
  CheckIcon,
  ChevronDown,
  ChevronRight,
  CopyIcon,
  CrosshairIcon,
  EllipsisVerticalIcon,
  FileCode2Icon,
  Flag,
  GitForkIcon,
  Loader2Icon,
  MessageSquare,
  PaperclipIcon,
  PencilIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  Terminal,
  Trash2Icon,
  Undo2Icon,
  UserIcon,
  Wrench,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Textarea } from "@/components/ui/textarea";
import { ApprovalDetail } from "@/components/approval-records";
import { cn } from "@/lib/utils";
import type { Activity, InterceptPending } from "@/lib/types";

export interface TranscriptChatActions {
  disabled?: boolean;
  deleteMode?: boolean;
  selectedTurnSeqs?: ReadonlySet<number>;
  onToggleTurnSelected?: (turnSeq: number) => void;
  onStartDeleteMode?: (turnSeq: number) => void;
  onEditTurn?: (turnSeq: number, nextContent: string) => Promise<boolean | void> | void;
  onRewindToTurn?: (turnSeq: number) => Promise<void> | void;
  onRegenerateTurn?: (turnSeq: number) => Promise<void> | void;
  onForkFromSeq?: (seq: number) => Promise<void> | void;
}

export interface TranscriptViewPrefs {
  compactMode?: boolean;
  expandSignal?: { mode: "expanded" | "collapsed"; rev: number };
}

function useCopiedFlash(durationMs = 1500): [boolean, () => void] {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  React.useEffect(() => () => clearTimeout(timerRef.current), []);
  const flash = React.useCallback(() => {
    setCopied(true);
    clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setCopied(false), durationMs);
  }, [durationMs]);
  return [copied, flash];
}

function stripMarkdownForCopy(md: string): string {
  return md
    .replace(/```[a-zA-Z0-9_-]*\n([\s\S]*?)```/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/^#{1,6}\s+/gm, "")
    .replace(/(\*\*|__)(.*?)\1/g, "$2")
    .replace(/(\*|_)(.*?)\1/g, "$2")
    .trim();
}

// ---- per-agent lane color (planner + work#1/#2/#3 …) ---------------------------
const workerColors = [
  "bg-sky-600",
  "bg-violet-600",
  "bg-teal-600",
  "bg-pink-600",
  "bg-orange-600",
];
function workerColor(name: string): string {
  if (name === "planner") return "bg-amber-600"; // the intent generator, distinct
  if (name === "mainagent") return "bg-primary";
  const m = /#(\d+)/.exec(name);
  const i = m ? (parseInt(m[1], 10) - 1) % workerColors.length : 0;
  return workerColors[Math.max(0, i)];
}

const chip = (worker: string) =>
  "mt-0.5 shrink-0 rounded px-1 text-[9px] font-medium text-white " + workerColor(worker);

// useInView latches true when the ref'd element first comes within `rootMargin` of
// the enclosing scroll viewport. Blocks that always show their full body (user
// bubbles, answers) use it to defer fetching that body until they're about to be
// seen — so opening a long thread doesn't fire a detail request for every off-
// screen step. Observes the ScrollArea viewport (falls back to eager load when
// IntersectionObserver is unavailable, e.g. SSR).
function useInView(rootMargin = "400px"): [React.RefObject<HTMLDivElement | null>, boolean] {
  const ref = React.useRef<HTMLDivElement | null>(null);
  const [inView, setInView] = React.useState(false);
  React.useEffect(() => {
    if (inView) return; // latch: once seen, stop observing
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const root = el.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null;
    const ob = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setInView(true);
      },
      { root, rootMargin },
    );
    ob.observe(el);
    return () => ob.disconnect();
  }, [inView, rootMargin]);
  return [ref, inView];
}

// A tool group pairs a tool_use with its matching tool_result (by tool_use_id)
// and any inline intercept_request approvals triggered before execution; a run of
// consecutive conversational steps (text/thinking/result) from the same agent is
// one "message".
type Group =
  | { type: "user"; key: number; step: Activity; intent?: boolean }
  | { type: "answer"; key: number; step: Activity }
  | { type: "round"; key: number; label: string }
  | { type: "tool"; key: number; worker: string; use?: Activity; result?: Activity; intercepts?: Activity[] }
  | { type: "msg"; key: number; worker: string; steps: Activity[] }
  | { type: "intercept"; key: number; step: Activity };

function extractInterceptToolName(step: Activity): string {
  const m = /tool\s+(\S+)\s+requests/.exec(step.summary);
  return m ? m[1] : step.tool || "";
}

function groupSteps(steps: Activity[], chat: boolean): Group[] {
  const out: Group[] = [];
  const byToolId = new Map<string, Extract<Group, { type: "tool" }>>();
  const toolGroups: Extract<Group, { type: "tool" }>[] = [];
  for (const s of steps) {
    if (s.kind === "usage") continue; // live token-usage marker — not a rendered step
    if (s.kind === "round") {
      out.push({ type: "round", key: s.seq, label: s.summary || "New round" }); // planner round boundary
      continue;
    }
    if (s.kind === "intercept_request") {
      // Attach approval card directly to its matching tool_use row so the UI
      // clearly shows the approval belongs to (and blocks) that exact command.
      let target = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      if (!target) {
        const reqTool = extractInterceptToolName(s);
        // 1) Prefer the first unresolved tool call with matching tool (+ worker) that has no approval yet.
        target = toolGroups.find(
          (g) =>
            !g.result &&
            !(g.intercepts && g.intercepts.length > 0) &&
            (!reqTool || g.use?.tool === reqTool) &&
            (!s.worker || !g.worker || g.worker === s.worker),
        );
        // 2) Fallback: first unresolved tool call with matching tool (e.g. second approval on same call).
        if (!target) {
          target = toolGroups.find(
            (g) =>
              !g.result &&
              (!reqTool || g.use?.tool === reqTool) &&
              (!s.worker || !g.worker || g.worker === s.worker),
          );
        }
      }
      if (target) {
        if (!target.intercepts) target.intercepts = [];
        target.intercepts.push(s);
      } else {
        out.push({ type: "intercept", key: s.seq, step: s });
      }
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      // human turn OR the LLM-generated intent leading a worker session — both are
      // right-aligned bubbles; `intent` swaps the avatar to a non-human icon.
      out.push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      continue;
    }
    // In a chat (main agent) the assistant's text/result IS the answer — render it
    // full (markdown), never collapsed. thinking still folds into a compact block.
    if (s.kind === "result" || (chat && s.kind === "text")) {
      out.push({ type: "answer", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "tool_use") {
      const g: Extract<Group, { type: "tool" }> = { type: "tool", key: s.seq, worker: s.worker, use: s };
      if (s.tool_use_id) byToolId.set(s.tool_use_id, g);
      toolGroups.push(g);
      out.push(g);
      continue;
    }
    if (s.kind === "tool_result") {
      // bind to its tool_use by id (NOT adjacency — tools can run in parallel)
      const g = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      if (g && !g.result) g.result = s;
      else out.push({ type: "tool", key: s.seq, worker: s.worker, result: s }); // orphan result
      continue;
    }
    const last = out[out.length - 1];
    if (last && last.type === "msg" && last.worker === s.worker) last.steps.push(s);
    else out.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
  }
  return out;
}

const kindLabel = (k: string) => (k === "thinking" ? "Thinking" : k === "result" ? "Summary" : "Note");

function ActivityTime({ ts }: { ts: string }) {
  const date = new Date(ts);
  if (!ts || Number.isNaN(date.getTime())) return null;
  return (
    <time
      dateTime={date.toISOString()}
      title={date.toLocaleString("zh-CN")}
      className="text-[10px] text-muted-foreground tabular-nums"
      suppressHydrationWarning
    >
      {date.toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })}
    </time>
  );
}

// toolInputText renders a tool_use input for display. For Bash it pulls the shell
// command out of the raw input JSON ({"command":…,"description":…}) so the UI shows
// the command itself instead of JSON; other tools fall back to the raw text.
function toolInputText(tool: string, raw: string): string {
  if (tool !== "Bash") return raw;
  // full input (expanded detail): parse and pull the command out.
  try {
    const o = JSON.parse(raw);
    if (o && typeof o.command === "string") return o.command;
  } catch {
    // collapsed-row summaries are truncated to ~200 chars by the backend, so the
    // JSON tail is cut off and JSON.parse fails — fall through and extract the
    // "command" field by hand, tolerating the missing closing quote.
  }
  const m = raw.match(/"command"\s*:\s*"((?:\\.|[^"\\])*)/);
  if (m) {
    try {
      // re-wrap the captured body and parse to unescape \n, \", \\, etc.
      return JSON.parse('"' + m[1] + '"');
    } catch {
      // truncated mid-escape — unescape the common sequences best-effort.
      return m[1].replace(/\\(["\\/nrt])/g, (_s, c) =>
        c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c,
      );
    }
  }
  return raw;
}

type ApprovalStatus = "pending" | "allowed" | "denied" | "timeout";

// InterceptCard renders an inline intercept_request approval card. The pending_id
// is extracted from the summary (format: "tool X requests approval (#N)") so buttons are
// available immediately without waiting for the detail load.
function InterceptCard({
  step,
  getDetail,
  nested = false,
  onStatusChange,
}: {
  step: Activity;
  getDetail: (seq: number) => Promise<string>;
  nested?: boolean;
  onStatusChange?: (seq: number, status: ApprovalStatus) => void;
}) {
  // extract pending_id from summary: "tool Bash requests approval (#42)"
  const pendingId = React.useMemo(() => {
    const m = /\(#(\d+)\)/.exec(step.summary);
    return m ? parseInt(m[1], 10) : null;
  }, [step.summary]);

  const toolName = React.useMemo(() => {
    const m = /tool\s+(\S+)\s+requests/.exec(step.summary);
    return m ? m[1] : step.summary;
  }, [step.summary]);

  const [detail, setDetail] = React.useState<Record<string, unknown> | null>(null);
  const [decided, setDecided] = React.useState<"allowed" | "denied" | "timeout" | null>(null);
  const [deciding, setDeciding] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);
  const [pending, setPending] = React.useState<InterceptPending | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [retry, setRetry] = React.useState(0);

  React.useEffect(() => {
    onStatusChange?.(step.seq, decided ?? "pending");
  }, [step.seq, decided, onStatusChange]);

  // Load persisted detail JSON + check the real current status from the backend
  // so that a page refresh shows the already-decided state instead of re-offering buttons.
  React.useEffect(() => {
    let live = true;
    getDetail(step.seq)
      .then((raw) => {
        if (!live || !raw) return;
        try { setDetail(JSON.parse(raw)); } catch { /* ignore */ }
      })
      .catch(() => {/* ignore */});
    return () => { live = false; };
  }, [step.seq, getDetail]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Retry explicitly reloads the same approval after a failed request.
  React.useEffect(() => {
    if (!pendingId) return;
    let live = true;
    api.interceptGetOne(pendingId)
      .then((p) => {
        if (!live) return;
        setPending(p);
        setStatusError("");
        if (p.status !== "pending") setDecided(p.status as "allowed" | "denied" | "timeout");
      })
      .catch((error) => { if (live) setStatusError((error as Error).message || "Failed to load approval details"); });
    return () => { live = false; };
  }, [pendingId, retry]);

  async function decide(decision: "allowed" | "denied") {
    if (step.inherited || !pendingId || deciding) return;
    setDeciding(true);
    try {
      await api.interceptDecide(pendingId, decision);
      setDecided(decision);
      toast.success(decision === "allowed" ? "Execution allowed" : "Execution denied");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDeciding(false);
    }
  }

  const inputStr = detail?.input
    ? JSON.stringify(detail.input).slice(0, 200)
    : null;

  const row = pending ? { ...pending, status: decided || pending.status, conv_title: "", conv_agent_key: "", rule_name: "" } : null;

  return (
    <div
      className={cn(
        "rounded-lg border p-2.5 text-xs",
        nested ? "ml-6 mt-1 mb-2" : "my-2 p-3",
        decided === "allowed"
          ? "border-emerald-400/40 bg-emerald-50/30 dark:bg-emerald-950/10"
          : decided === "denied"
            ? "border-red-400/40 bg-red-50/30 dark:bg-red-950/10"
            : "border-amber-400/50 bg-amber-50/40 dark:bg-amber-950/15",
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2 min-w-0">
          <ShieldAlertIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium">
              <span className="text-amber-700 dark:text-amber-400">Approval request</span>
              <code className="rounded bg-amber-100 dark:bg-amber-900/50 px-1 font-mono text-amber-800 dark:text-amber-300">
                {toolName}
              </code>
              {pendingId && (
                <span className="text-muted-foreground">#{pendingId}</span>
              )}
            </div>
            {inputStr && (
              <p className="font-mono text-muted-foreground truncate">{inputStr}</p>
            )}
          </div>
        </div>

        {step.inherited ? (
          <Badge variant="outline">History · Read-only</Badge>
        ) : decided ? (
          <span className={
            "shrink-0 rounded px-2 py-0.5 text-[11px] font-medium " +
            (decided === "allowed"
              ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-400"
              : decided === "timeout"
                ? "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400"
                : "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-400")
          }>
            {decided === "allowed" ? "Allowed" : decided === "timeout" ? "Timed out" : "Denied"}
          </span>
        ) : (
          <div className="flex shrink-0 gap-1.5">
            <Button
              size="sm"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("allowed")}
            >
              <CheckIcon className="h-3 w-3" />
              Allow
            </Button>
            <Button
              size="sm"
              variant="destructive"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("denied")}
            >
              <XIcon className="h-3 w-3" />
              Deny
            </Button>
          </div>
        )}
      </div>
      {pendingId ? (
        <Collapsible open={expanded} onOpenChange={setExpanded} className="mt-2 min-w-0">
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="sm" aria-label={expanded ? "Collapse approval details" : "Expand approval details"}>
              {expanded ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
              {expanded ? "Collapse approval details" : "Expand approval details"}
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            {expanded && row ? (
              <ApprovalDetail
                row={row}
                busy={deciding}
                decide={(_id, decision) => decide(decision)}
                revision={retry}
                readOnly={Boolean(step.inherited)}
                defaultExpanded
                onResolved={setDecided}
              />
            ) : statusError ? (
              <div className="flex flex-wrap items-center gap-2 p-3" role="alert">
                <span>{statusError}</span>
                <Button variant="outline" size="sm" onClick={() => setRetry((value) => value + 1)}>Retry details</Button>
              </div>
            ) : <p className="p-3 text-muted-foreground">Loading approval details…</p>}
          </CollapsibleContent>
        </Collapsible>
      ) : null}
    </div>
  );
}

// ToolBlock renders ONE tool call: the command and its result bound into a single
// row (collapsed shows the command + a status/result preview; expand shows the
// full input AND output together). Any attached approval cards render directly
// underneath the tool row so users never mistake a pending/queued command for
// one that already executed.
function ToolBlock({
  group,
  getDetail,
  showWorker,
  focused = false,
  queuedAhead = false,
  expandSignal,
}: {
  group: Extract<Group, { type: "tool" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
  focused?: boolean;
  queuedAhead?: boolean;
  expandSignal?: { mode: "expanded" | "collapsed"; rev: number };
}) {
  const [open, setOpen] = React.useState(focused);
  const [approvalMap, setApprovalMap] = React.useState<Record<number, ApprovalStatus>>({});
  const handleApprovalStatus = React.useCallback((seq: number, status: ApprovalStatus) => {
    setApprovalMap((prev) => (prev[seq] === status ? prev : { ...prev, [seq]: status }));
  }, []);
  const lastExpandRevRef = React.useRef(expandSignal?.rev ?? 0);
  React.useEffect(() => {
    if (!expandSignal || expandSignal.rev === lastExpandRevRef.current) return;
    lastExpandRevRef.current = expandSignal.rev;
    setOpen(expandSignal.mode === "expanded");
  }, [expandSignal]);
  const targetRef = React.useRef<HTMLElement>(null);
  const [detail, setDetail] = React.useState<string | null>(null);
  // what we last loaded, keyed by the underlying step seqs. When the tool result
  // arrives after we expanded mid-run (command only), this key changes and the
  // effect below re-fetches — so the output shows up instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const { use, result, intercepts } = group;
  const toolName = use?.tool || result?.tool || "Tool";
  const hasIntercepts = Boolean(intercepts && intercepts.length > 0);
  const latestApproval: ApprovalStatus | null = React.useMemo(() => {
    if (!intercepts || intercepts.length === 0) return null;
    const statuses = intercepts.map((ic) => approvalMap[ic.seq] ?? "pending");
    if (statuses.includes("pending")) return "pending";
    if (statuses.includes("denied")) return "denied";
    if (statuses.includes("timeout")) return "timeout";
    return "allowed";
  }, [intercepts, approvalMap]);

  const waitingApproval = !result && latestApproval === "pending";
  const deniedBeforeRun = !result && (latestApproval === "denied" || latestApproval === "timeout");
  const queued = !result && !hasIntercepts && queuedAhead;
  const running = !result && !waitingApproval && !deniedBeforeRun && !queued;
  const ok = !!result && !result.is_error;
  const ToolIcon = waitingApproval ? ShieldAlertIcon : toolName === "Bash" ? Terminal : Wrench;
  const iconTone = waitingApproval
    ? "text-amber-500"
    : deniedBeforeRun
      ? "text-red-500"
      : queued
        ? "text-muted-foreground"
        : running
          ? "text-sky-600 dark:text-sky-400"
          : ok
            ? "text-emerald-600 dark:text-emerald-400"
            : "text-red-600 dark:text-red-400";
  const rawCmd =
    use && use.summary.startsWith(toolName) ? use.summary.slice(toolName.length).trimStart() : (use?.summary ?? "");
  const cmd = toolInputText(toolName, rawCmd);

  let statusNode: React.ReactNode;
  if (waitingApproval) {
    statusNode = (
      <span className="ml-auto shrink-0 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 dark:bg-amber-900/40 dark:text-amber-300">
        Pending approval
      </span>
    );
  } else if (deniedBeforeRun) {
    statusNode = (
      <span className="ml-auto shrink-0 rounded bg-red-100 px-1.5 py-0.5 text-[10px] font-medium text-red-700 dark:bg-red-900/40 dark:text-red-400">
        {latestApproval === "timeout" ? "Timed out" : "Denied"}
      </span>
    );
  } else if (queued) {
    statusNode = (
      <span className="ml-auto shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
        Queued
      </span>
    );
  } else if (running) {
    statusNode = <span className="ml-auto shrink-0 font-medium text-muted-foreground">Running…</span>;
  } else if (ok) {
    statusNode = <span className="ml-auto shrink-0 font-medium text-emerald-600 dark:text-emerald-400">✓</span>;
  } else {
    statusNode = <span className="ml-auto shrink-0 font-medium text-red-600 dark:text-red-400">✕ Failed</span>;
  }

  // key over the seqs we'd load; changes when the result (or command) arrives.
  const detailKey = `${use?.seq ?? ""}:${result?.seq ?? ""}`;
  React.useEffect(() => {
    if (!open || loadedKey.current === detailKey) return;
    let live = true;
    const segs: { label: string; seq: number }[] = [];
    if (use) segs.push({ label: "Command", seq: use.seq });
    if (result) segs.push({ label: "Output" + (result.is_error ? " ✕" : " ✓"), seq: result.seq });
    void Promise.all(
      segs.map((x) =>
        getDetail(x.seq)
          .then((d) => d || "(empty)")
          .catch(() => "(failed to load)"),
      ),
    ).then((parts) => {
      if (!live) return;
      setDetail(
        segs
          .map((x, i) => `[${x.label}]\n${x.label === "Command" ? toolInputText(toolName, parts[i]) : parts[i]}`)
          .join("\n\n"),
      );
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, use, result, getDetail, toolName]);

  const scrolledRef = React.useRef(false);
  React.useEffect(() => {
    scrolledRef.current = false;
    if (focused) setOpen(true);
  }, [focused]);
  React.useEffect(() => {
    if (!focused || !open || detail === null || scrolledRef.current) return;
    const el = targetRef.current;
    const viewport = el?.closest('[data-slot="scroll-area-viewport"]');
    if (!el || !viewport) return;
    scrolledRef.current = true;
    const center = () => {
      const rect = el.getBoundingClientRect();
      const bounds = viewport.getBoundingClientRect();
      viewport.scrollTop += rect.top + rect.height / 2 - bounds.top - bounds.height / 2;
    };
    // User bubbles load their full text lazily. Allow their initial layout to
    // settle, but stop anchoring immediately if the user interacts or after 2s.
    const observer = new ResizeObserver(center);
    observer.observe(el.parentElement ?? el);
    observer.observe(viewport);
    const stop = () => observer.disconnect();
    viewport.addEventListener("wheel", stop, { passive: true, once: true });
    viewport.addEventListener("touchstart", stop, { passive: true, once: true });
    viewport.addEventListener("pointerdown", stop, { once: true });
    const frame = requestAnimationFrame(center);
    const timer = setTimeout(stop, 2000);
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(timer);
      stop();
      viewport.removeEventListener("wheel", stop);
      viewport.removeEventListener("touchstart", stop);
      viewport.removeEventListener("pointerdown", stop);
    };
  }, [focused, open, detail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <section
      ref={targetRef}
      aria-label={focused ? `Focused tool call #${use?.seq}` : undefined}
      className={focused ? "rounded-lg border-2 border-primary bg-primary/5 p-3 text-xs" : "text-xs"}
    >
      <button type="button" onClick={toggle} className="flex w-full items-start gap-2 py-1 text-left hover:bg-muted/40">
        <span className="mt-0.5 text-muted-foreground">
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
        </span>
        <ToolIcon className={"mt-0.5 size-3.5 shrink-0 " + iconTone} />
        {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
        <span className="shrink-0 font-medium text-sky-600 dark:text-sky-400">{toolName}</span>
        {cmd && <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground">{cmd}</span>}
        {statusNode}
      </button>
      {intercepts && intercepts.length > 0 && (
        <div className="flex flex-col">
          {intercepts.map((ic) => (
            <InterceptCard
              key={"ic" + ic.seq}
              step={ic}
              getDetail={getDetail}
              nested
              onStatusChange={handleApprovalStatus}
            />
          ))}
        </div>
      )}
      {open && (
        <pre className="ml-7 mb-1 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">
          {detail ?? "Loading…"}
        </pre>
      )}
    </section>
  );
}

// MessageBlock renders a coalesced agent message (merged streaming text/thinking/
// result fragments into one block) so the conversation reads as messages, not rows.
function MessageBlock({
  group,
  getDetail,
  showWorker,
  expandSignal,
}: {
  group: Extract<Group, { type: "msg" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
  expandSignal?: { mode: "expanded" | "collapsed"; rev: number };
}) {
  const [open, setOpen] = React.useState(false);
  const lastExpandRevRef = React.useRef(expandSignal?.rev ?? 0);
  React.useEffect(() => {
    if (!expandSignal || expandSignal.rev === lastExpandRevRef.current) return;
    lastExpandRevRef.current = expandSignal.rev;
    setOpen(expandSignal.mode === "expanded");
  }, [expandSignal]);
  const [detail, setDetail] = React.useState<string | null>(null);
  // like ToolBlock: keyed by the group's step seqs so streamed steps arriving
  // after an early expand re-fetch instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const speak = group.steps.filter((s) => s.kind !== "thinking");
  const hasThinking = group.steps.some((s) => s.kind === "thinking");
  const isError = group.steps.some((s) => s.is_error);
  const body = (speak.length ? speak : group.steps).map((s) => s.summary).join("  ") || "…";
  const Icon = isError ? Flag : MessageSquare;
  const tone = isError ? "text-red-600 dark:text-red-400" : "text-foreground";

  const detailKey = group.steps.map((s) => s.seq).join(",");
  React.useEffect(() => {
    if (!open || loadedKey.current === detailKey) return;
    let live = true;
    void Promise.all(
      group.steps.map((s) =>
        getDetail(s.seq)
          .then((d) => d || s.summary)
          .catch(() => s.summary),
      ),
    ).then((parts) => {
      if (!live) return;
      setDetail(group.steps.map((s, i) => `[${kindLabel(s.kind)}]\n${parts[i]}`).join("\n\n"));
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, group.steps, getDetail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <div className="text-xs">
      <button type="button" onClick={toggle} className="flex w-full items-start gap-2 py-1 text-left hover:bg-muted/40">
        <span className="mt-0.5 text-muted-foreground">
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
        </span>
        <Icon className={"mt-0.5 size-3.5 shrink-0 " + tone} />
        {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
        <span className={"min-w-0 flex-1 truncate " + tone}>
          {body}
          {hasThinking && <span className="ml-1 text-[10px] text-muted-foreground">· includes thinking</span>}
        </span>
      </button>
      {open && (
        <pre className="ml-7 mb-1 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">
          {detail ?? "Loading…"}
        </pre>
      )}
    </div>
  );
}

// UserRow renders a right-aligned chat bubble: either a human turn (the message you
// sent the main agent) or, in a worker session, the LLM-generated intent that leads
// it (intent=true) — same bubble, but a target icon instead of the human avatar.
// summary is a truncated first line, so the full message is pulled from the detail
// and shown in full (bubble is whitespace-pre-wrap, so long/multi-line text wraps).
// fmtBytes renders a human file size for attachment chips.
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

type MsgAttachment = { name: string; path: string; size: number };

// parseUserBody splits a user turn's body into text + attachments. The backend stores
// Detail as JSON {text, attachments} when files were uploaded, else plain text — so we
// parse defensively and fall back to treating the whole body as text.
function parseUserBody(body: string): { text: string; attachments: MsgAttachment[] } {
  if (body.startsWith("{")) {
    try {
      const p = JSON.parse(body);
      if (p && Array.isArray(p.attachments)) {
        return { text: typeof p.text === "string" ? p.text : "", attachments: p.attachments };
      }
    } catch {
      /* plain text that merely starts with "{" */
    }
  }
  return { text: body, attachments: [] };
}

function UserRow({
  step,
  intent,
  getDetail,
  chatActions,
  turnSeq,
  located,
}: {
  step: Activity;
  intent?: boolean;
  getDetail: (seq: number) => Promise<string>;
  chatActions?: TranscriptChatActions;
  turnSeq?: number;
  located?: boolean;
}) {
  const Icon = intent ? CrosshairIcon : UserIcon;
  const [ref, inView] = useInView();
  // Optimistic echoes carry their detail inline; persisted rows lazy-load it on scroll.
  const inline = step.detail && step.detail.length > 0 ? step.detail : null;
  const [full, setFull] = React.useState<string | null>(inline);
  const [copied, flashCopied] = useCopiedFlash();
  const [editing, setEditing] = React.useState(false);
  const [draft, setDraft] = React.useState("");
  const [submittingEdit, setSubmittingEdit] = React.useState(false);
  const [menuOpen, setMenuOpen] = React.useState(false);
  const editTextareaRef = React.useRef<HTMLTextAreaElement>(null);

  React.useEffect(() => {
    if (inline) return; // already have the body (optimistic echo)
    if (!inView) return; // fetch the full message only when the bubble nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary, inline]);

  const { text, attachments } = parseUserBody(full ?? step.summary);
  const effectiveTurnSeq = turnSeq ?? step.seq;
  const canAct = Boolean(chatActions && !intent && !chatActions.deleteMode);
  const actionsDisabled = Boolean(chatActions?.disabled);

  const openEditor = React.useCallback(async () => {
    let bodyText = text;
    if (full === null) {
      try {
        const d = await getDetail(step.seq);
        const parsed = parseUserBody(d || step.summary);
        bodyText = parsed.text;
        setFull(d || step.summary);
      } catch {
        /* fallback to current text */
      }
    }
    setDraft(bodyText);
    setEditing(true);
    requestAnimationFrame(() => {
      editTextareaRef.current?.focus();
      const len = bodyText.length;
      editTextareaRef.current?.setSelectionRange(len, len);
    });
  }, [text, full, getDetail, step.seq, step.summary]);

  const submitEdit = React.useCallback(async () => {
    const trimmed = draft.trim();
    if (!trimmed || !chatActions?.onEditTurn || submittingEdit) return;
    setSubmittingEdit(true);
    try {
      const res = await chatActions.onEditTurn(effectiveTurnSeq, trimmed);
      if (res !== false) setEditing(false);
    } finally {
      setSubmittingEdit(false);
    }
  }, [draft, chatActions, effectiveTurnSeq, submittingEdit]);

  const handleCopy = React.useCallback(() => {
    if (!text) return;
    void navigator.clipboard?.writeText(text).then(flashCopied);
  }, [text, flashCopied]);

  return (
    <div
      ref={ref}
      data-activity-seq={step.seq}
      data-turn-anchor={effectiveTurnSeq}
      className={cn(
        "group/user mt-3 mb-2 flex min-w-0 justify-end gap-2 rounded-lg transition-all duration-500",
        located && "bg-primary/10 px-2 py-1.5 ring-2 ring-primary/60",
      )}
    >
      <div className={cn("flex min-w-0 flex-col items-end gap-1.5", editing ? "w-full max-w-[90%]" : "max-w-[85%]")}>
        {attachments.length > 0 && (
          <div className="flex min-w-0 max-w-full flex-wrap justify-end gap-1.5">
            {attachments.map((a) => (
              <div
                key={a.path}
                className="flex min-w-0 max-w-full items-center gap-1.5 rounded-md border bg-card px-2 py-1 text-xs shadow-sm"
                title={a.path}
              >
                <PaperclipIcon className="size-3 shrink-0 text-primary" />
                <span className="max-w-[180px] truncate font-medium">{a.name}</span>
                <span className="shrink-0 text-muted-foreground">{fmtBytes(a.size)}</span>
              </div>
            ))}
          </div>
        )}
        {editing ? (
          <div className="w-full rounded-xl border bg-background p-2.5 shadow-sm">
            <Textarea
              ref={editTextareaRef}
              value={draft}
              disabled={submittingEdit}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  setEditing(false);
                } else if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  void submitEdit();
                }
              }}
              rows={Math.min(10, Math.max(2, draft.split("\n").length + 1))}
              className="min-h-14 resize-y text-sm"
              placeholder="แก้ไขข้อความเพื่อย้อนกลับและส่งใหม่…"
            />
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-muted-foreground">
                การบันทึกจะย้อนประวัติตั้งแต่รอบนี้เป็นต้นไปแล้วส่งคำถามใหม่ (⌘/Ctrl+Enter)
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2.5 text-xs"
                  disabled={submittingEdit}
                  onClick={() => setEditing(false)}
                >
                  ยกเลิก
                </Button>
                <Button
                  type="button"
                  size="sm"
                  className="h-7 gap-1 px-2.5 text-xs"
                  disabled={submittingEdit || !draft.trim()}
                  onClick={() => void submitEdit()}
                >
                  {submittingEdit && <Loader2Icon className="size-3 animate-spin" />}
                  บันทึก &amp; ส่งใหม่
                </Button>
              </div>
            </div>
          </div>
        ) : (
          text && (
            <div className="min-w-0 max-w-full whitespace-pre-wrap rounded-lg rounded-tr-sm bg-primary px-3 py-1.5 text-sm text-primary-foreground [overflow-wrap:anywhere]">
              {text}
            </div>
          )
        )}
        {!editing && (
          <div className="flex items-center gap-1">
            {canAct && (
              <div
                className={cn(
                  "flex items-center gap-0.5 transition-opacity duration-150",
                  menuOpen
                    ? "opacity-100"
                    : "opacity-0 group-hover/user:opacity-100 focus-within:opacity-100",
                )}
              >
                {text && (
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex size-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                    title="คัดลอกข้อความ"
                    aria-label="คัดลอกข้อความ"
                  >
                    {copied ? (
                      <CheckIcon className="size-3 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <CopyIcon className="size-3" />
                    )}
                  </button>
                )}
                {chatActions?.onEditTurn && (
                  <button
                    type="button"
                    disabled={actionsDisabled}
                    onClick={() => void openEditor()}
                    className="inline-flex size-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
                    title="แก้ไขและส่งใหม่ (Edit & Resend)"
                    aria-label="แก้ไขและส่งใหม่"
                  >
                    <PencilIcon className="size-3" />
                  </button>
                )}
                <DropdownMenu open={menuOpen} onOpenChange={setMenuOpen}>
                  <DropdownMenuTrigger asChild>
                    <button
                      type="button"
                      className="inline-flex size-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                      title="ตัวเลือกเพิ่มเติม"
                      aria-label="ตัวเลือกเพิ่มเติม"
                    >
                      <EllipsisVerticalIcon className="size-3.5" />
                    </button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-52">
                    {chatActions?.onEditTurn && (
                      <DropdownMenuItem disabled={actionsDisabled} onSelect={() => void openEditor()}>
                        <PencilIcon className="size-3.5" />
                        แก้ไขและส่งใหม่
                      </DropdownMenuItem>
                    )}
                    {chatActions?.onForkFromSeq && (
                      <DropdownMenuItem
                        disabled={actionsDisabled}
                        onSelect={() => void chatActions.onForkFromSeq?.(step.seq)}
                      >
                        <GitForkIcon className="size-3.5" />
                        Fork แชทจากรอบนี้
                      </DropdownMenuItem>
                    )}
                    {chatActions?.onRewindToTurn && (
                      <DropdownMenuItem
                        disabled={actionsDisabled}
                        onSelect={() => void chatActions.onRewindToTurn?.(effectiveTurnSeq)}
                      >
                        <Undo2Icon className="size-3.5" />
                        ย้อนกลับไปก่อนข้อความนี้
                      </DropdownMenuItem>
                    )}
                    {chatActions?.onStartDeleteMode && (
                      <>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          disabled={actionsDisabled}
                          onSelect={() => chatActions.onStartDeleteMode?.(effectiveTurnSeq)}
                        >
                          <Trash2Icon className="size-3.5" />
                          ลบข้อความ (เลือกได้หลายรอบ)
                        </DropdownMenuItem>
                      </>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            )}
            <ActivityTime ts={step.ts} />
          </div>
        )}
      </div>
      <div className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10">
        <Icon className="size-3.5 text-primary" />
      </div>
    </div>
  );
}

// AnswerBlock renders the agent's FINAL answer (kind="result") in full — never
// collapsed. The summary is a truncated first line, so the full text is pulled
// from the detail and shown inline.
function AnswerBlock({
  step,
  getDetail,
  chatActions,
  turnSeq,
  isLastAnswer,
  located,
}: {
  step: Activity;
  getDetail: (seq: number) => Promise<string>;
  chatActions?: TranscriptChatActions;
  turnSeq?: number;
  isLastAnswer?: boolean;
  located?: boolean;
}) {
  const [ref, inView] = useInView();
  const [full, setFull] = React.useState<string | null>(null);
  const [copiedText, flashCopiedText] = useCopiedFlash();
  const [copiedMd, flashCopiedMd] = useCopiedFlash();
  const [forkPending, setForkPending] = React.useState(false);

  React.useEffect(() => {
    if (!inView) return; // fetch the full answer only when it nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary]);

  const content = full ?? step.summary;
  const showFooter = Boolean(chatActions && !chatActions.deleteMode);
  const actionsDisabled = Boolean(chatActions?.disabled);

  const handleCopy = React.useCallback(
    (mode: "text" | "md") => {
      if (!content) return;
      const val = mode === "md" ? content : stripMarkdownForCopy(content);
      void navigator.clipboard?.writeText(val).then(mode === "md" ? flashCopiedMd : flashCopiedText);
    },
    [content, flashCopiedMd, flashCopiedText],
  );

  const handleFork = React.useCallback(async () => {
    if (!chatActions?.onForkFromSeq || forkPending || actionsDisabled) return;
    setForkPending(true);
    try {
      await chatActions.onForkFromSeq(step.seq);
    } finally {
      setForkPending(false);
    }
  }, [chatActions, step.seq, forkPending, actionsDisabled]);

  return (
    <div
      ref={ref}
      data-activity-seq={step.seq}
      className={cn(
        "group/ans mb-2 mt-1 flex min-w-0 flex-col gap-1 rounded-lg transition-all duration-500",
        located && "bg-primary/10 p-1.5 ring-2 ring-primary/60",
      )}
    >
      <div
        className={
          "min-w-0 flex-1 break-words rounded-lg bg-muted px-3 py-2 " +
          (step.is_error ? "text-sm text-red-600 dark:text-red-400" : "")
        }
      >
        {step.is_error ? (
          <span className="whitespace-pre-wrap">{content}</span>
        ) : (
          <Markdown text={content} />
        )}
      </div>
      <div className="flex flex-wrap items-center gap-1 px-0.5">
        <ActivityTime ts={step.ts} />
        {showFooter && (
          <div
            className={cn(
              "ml-1 flex items-center gap-0.5 transition-opacity duration-150",
              isLastAnswer
                ? "opacity-90 hover:opacity-100"
                : "opacity-0 group-hover/ans:opacity-100 focus-within:opacity-100",
            )}
          >
            <button
              type="button"
              onClick={() => handleCopy("text")}
              className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              title="คัดลอกข้อความ"
              aria-label="คัดลอกข้อความ"
            >
              {copiedText ? (
                <CheckIcon className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <CopyIcon className="size-3" />
              )}
              <span className="hidden sm:inline">{copiedText ? "คัดลอกแล้ว" : "Copy"}</span>
            </button>
            <button
              type="button"
              onClick={() => handleCopy("md")}
              className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              title="คัดลอกเป็น Markdown"
              aria-label="คัดลอกเป็น Markdown"
            >
              {copiedMd ? (
                <CheckIcon className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <FileCode2Icon className="size-3" />
              )}
              <span className="hidden sm:inline">{copiedMd ? "Copied MD" : "MD"}</span>
            </button>
            {chatActions?.onForkFromSeq && (
              <button
                type="button"
                disabled={actionsDisabled || forkPending}
                onClick={() => void handleFork()}
                className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
                title="Fork แชทต่อจากจุดนี้ (คัดลอกประวัติและบริบทโมเดลถึงรอบนี้)"
                aria-label="Fork แชทต่อจากจุดนี้"
              >
                {forkPending ? <Loader2Icon className="size-3 animate-spin" /> : <GitForkIcon className="size-3" />}
                <span className="hidden sm:inline">Fork</span>
              </button>
            )}
            {turnSeq != null && chatActions?.onRegenerateTurn && (
              <button
                type="button"
                disabled={actionsDisabled}
                onClick={() => void chatActions.onRegenerateTurn?.(turnSeq)}
                className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
                title="สร้างคำตอบรอบนี้ใหม่ (Regenerate)"
                aria-label="สร้างคำตอบรอบนี้ใหม่"
              >
                <RotateCcwIcon className="size-3" />
                <span className="hidden sm:inline">Retry</span>
              </button>
            )}
            {turnSeq != null && chatActions?.onStartDeleteMode && (
              <button
                type="button"
                disabled={actionsDisabled}
                onClick={() => chatActions.onStartDeleteMode?.(turnSeq)}
                className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-muted-foreground transition-colors hover:bg-destructive/10 hover:text-destructive disabled:pointer-events-none disabled:opacity-40"
                title="ลบรอบสนทนานี้ (เข้าโหมดเลือกหลายรอบ)"
                aria-label="ลบรอบสนทนานี้"
              >
                <Trash2Icon className="size-3" />
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

interface TurnBucket {
  turnSeq: number | null; // null = orphan steps before first user message
  groups: Group[];
}

function bucketGroupsByTurn(groups: Group[]): TurnBucket[] {
  const buckets: TurnBucket[] = [];
  let cur: TurnBucket | null = null;
  for (const g of groups) {
    if (g.type === "user" && !g.intent) {
      cur = { turnSeq: g.step.seq, groups: [g] };
      buckets.push(cur);
    } else if (cur) {
      cur.groups.push(g);
    } else {
      cur = { turnSeq: null, groups: [g] };
      buckets.push(cur);
    }
  }
  return buckets;
}

// ExecView renders an agent execution replay (planner / worker / main agent) in
// the compact, grouped, expand-to-detail format — thinking, tool calls/results,
// and (for the main agent) the human turns. Worker lane chips show only when the
// view actually mixes agents.
function ExecView({
  activity,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
  locatedSeq,
  chatActions,
  viewPrefs,
}: {
  activity: Activity[];
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
  locatedSeq?: number | null;
  chatActions?: TranscriptChatActions;
  viewPrefs?: TranscriptViewPrefs;
}) {
  const showWorker = new Set(activity.map((a) => a.worker)).size > 1;
  // default detail fetcher: the task-scoped activity endpoint. The chat page passes
  // its own (conversation-scoped) fetcher instead.
  const getDetail = React.useCallback(
    (seq: number) => (fetchDetail ? fetchDetail(seq) : api.activityDetail(seq, taskId).then((r) => r.detail ?? "")),
    [fetchDetail, taskId],
  );
  const groups = React.useMemo(() => groupSteps(activity, !!chat), [activity, chat]);
  const lastAnswerKey = React.useMemo(() => {
    for (let i = groups.length - 1; i >= 0; i--) {
      if (groups[i].type === "answer") return groups[i].key;
    }
    return -1;
  }, [groups]);

  // Track tool groups that are queued behind an earlier unresolved tool in the
  // same run (e.g. a 3-tool batch where tool #1 is waiting for human approval
  // before tools #2 and #3 can even enter preToolUse).
  const queuedToolKeys = React.useMemo(() => {
    const set = new Set<number>();
    let hasUnresolvedAhead = false;
    for (const g of groups) {
      if (g.type === "user" || g.type === "round") {
        hasUnresolvedAhead = false;
        continue;
      }
      if (g.type === "tool") {
        if (!g.result && !(g.intercepts && g.intercepts.length > 0) && hasUnresolvedAhead) {
          set.add(g.key);
        }
        if (!g.result) {
          hasUnresolvedAhead = true;
        }
      }
    }
    return set;
  }, [groups]);

  const renderGroup = (g: Group, turnSeq?: number) => {
    if (g.type === "round") {
      return (
        <div key={"r" + g.key} className="my-2 flex items-center gap-2 text-[10px] font-medium text-muted-foreground">
          <span className="h-px flex-1 bg-border" />
          {g.label}
          <span className="h-px flex-1 bg-border" />
        </div>
      );
    }
    if (g.type === "user") {
      return (
        <UserRow
          key={"u" + g.key}
          step={g.step}
          intent={g.intent}
          getDetail={getDetail}
          chatActions={chatActions}
          turnSeq={turnSeq}
          located={locatedSeq != null && g.step.seq === locatedSeq}
        />
      );
    }
    if (g.type === "answer") {
      return (
        <AnswerBlock
          key={"a" + g.key}
          step={g.step}
          getDetail={getDetail}
          chatActions={chatActions}
          turnSeq={turnSeq}
          isLastAnswer={g.key === lastAnswerKey}
          located={locatedSeq != null && g.step.seq === locatedSeq}
        />
      );
    }
    if (g.type === "tool") {
      return (
        <ToolBlock
          key={"t" + g.key}
          group={g}
          getDetail={getDetail}
          showWorker={showWorker}
          focused={focusedSeq != null && g.use?.seq === focusedSeq}
          queuedAhead={queuedToolKeys.has(g.key)}
          expandSignal={viewPrefs?.expandSignal}
        />
      );
    }
    if (g.type === "intercept") {
      return <InterceptCard key={"ic" + g.key} step={g.step} getDetail={getDetail} />;
    }
    // Compact mode hides pure thinking blocks cleanly while keeping errors & answers visible.
    if (viewPrefs?.compactMode && g.steps.every((s) => s.kind === "thinking" && !s.is_error)) {
      return null;
    }
    return (
      <MessageBlock
        key={"m" + g.key}
        group={g}
        getDetail={getDetail}
        showWorker={showWorker}
        expandSignal={viewPrefs?.expandSignal}
      />
    );
  };

  if (!chatActions) {
    return <div className="flex flex-col">{groups.map((g) => renderGroup(g))}</div>;
  }

  const buckets = bucketGroupsByTurn(groups);
  const deleteMode = Boolean(chatActions.deleteMode);

  return (
    <div className="flex flex-col">
      {buckets.map((bucket, idx) => {
        const tSeq = bucket.turnSeq;
        const selected = tSeq != null && Boolean(chatActions.selectedTurnSeqs?.has(tSeq));
        return (
          <div
            key={tSeq != null ? `turn-${tSeq}` : `orphan-${idx}`}
            data-turn-bucket={tSeq ?? undefined}
            className={cn(
              "relative flex min-w-0 items-start gap-2 rounded-xl transition-colors",
              deleteMode && tSeq != null && "my-1 px-2 py-1",
              deleteMode && tSeq != null && (selected ? "bg-destructive/6 ring-1 ring-destructive/40" : "hover:bg-muted/30"),
            )}
            onClick={
              deleteMode && tSeq != null
                ? (e) => {
                    if ((e.target as HTMLElement).closest("button, a, input, textarea")) return;
                    chatActions.onToggleTurnSelected?.(tSeq);
                  }
                : undefined
            }
          >
            {deleteMode && tSeq != null && (
              <div className="pt-4">
                <Checkbox
                  checked={selected}
                  disabled={chatActions.disabled}
                  onCheckedChange={() => chatActions.onToggleTurnSelected?.(tSeq)}
                  aria-label={`เลือกรอบสนทนา #${tSeq} เพื่อลบ`}
                />
              </div>
            )}
            <div className="flex min-w-0 flex-1 flex-col">
              {bucket.groups.map((g) => renderGroup(g, tSeq ?? undefined))}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// Transcript renders a session's activity as a compact grouped execution replay:
// human turns, thinking, tool calls (command+result paired), and messages — for
// the main agent (interactive) and worker/planner (read-only) alike.
export function Transcript({
  activity,
  live,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
  locatedSeq,
  chatActions,
  viewPrefs,
}: {
  activity: Activity[];
  live?: boolean;
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
  locatedSeq?: number | null;
  chatActions?: TranscriptChatActions;
  viewPrefs?: TranscriptViewPrefs;
}) {
  const transcriptRef = React.useRef<HTMLDivElement>(null);
  const [focusPadding, setFocusPadding] = React.useState(0);
  React.useLayoutEffect(() => {
    if (focusedSeq == null) { setFocusPadding(0); return; }
    const viewport = transcriptRef.current?.closest('[data-slot="scroll-area-viewport"]');
    if (!viewport) return;
    const measure = () => setFocusPadding(viewport.clientHeight / 2);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(viewport);
    return () => observer.disconnect();
  }, [focusedSeq]);
  return (
    <div ref={transcriptRef} className="flex flex-col gap-1" style={focusPadding ? { paddingBlock: focusPadding } : undefined}>
      <ExecView
        activity={activity}
        taskId={taskId}
        chat={chat}
        fetchDetail={fetchDetail}
        focusedSeq={focusedSeq}
        locatedSeq={locatedSeq}
        chatActions={chatActions}
        viewPrefs={viewPrefs}
      />
      {live && (
        <div className="flex items-center gap-2 pl-2 pt-1 text-xs text-muted-foreground">
          <span className="flex gap-1">
            <span className="size-1.5 animate-bounce rounded-full bg-blue-500 [animation-delay:-0.3s]" />
            <span className="size-1.5 animate-bounce rounded-full bg-blue-500 [animation-delay:-0.15s]" />
            <span className="size-1.5 animate-bounce rounded-full bg-blue-500" />
          </span>
          Live streaming…
        </div>
      )}
    </div>
  );
}
