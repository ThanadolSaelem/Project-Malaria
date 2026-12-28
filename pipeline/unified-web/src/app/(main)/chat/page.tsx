"use client";

import * as React from "react";
import Link from "next/link";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  Bot,
  ChevronDownIcon,
  ChevronRightIcon,
  ClockIcon,
  DownloadIcon,
  FileTextIcon,
  FolderOpenIcon,
  FolderUpIcon,
  GitForkIcon,
  GlobeIcon,
  HelpCircleIcon,
  ListChecksIcon,
  Loader2Icon,
  MessageSquareIcon,
  MonitorIcon,
  MoreHorizontalIcon,
  NetworkIcon,
  PaperclipIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  RadarIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  Square,
  Trash2Icon,
  UploadIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { MentionTextarea } from "@/components/mention-textarea";
import { Markdown } from "@/components/markdown";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { Transcript, type TranscriptChatActions } from "@/components/transcript";
import { ComputerUseComposerButton, ComputerUsePanel } from "./_components/computer-use-panel";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { useSmartPoll } from "@/hooks/use-smart-poll";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { isBtwCommand } from "@/lib/side-questions";
import type {
  Activity,
  Agent,
  ChatAttachment,
  Conversation,
  ConversationLink,
  ConversationTurnSummary,
  LLMProfile,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { ChatHeaderControls } from "./_components/chat-header-controls";
import { ConversationSearchDialog } from "./_components/conversation-search-dialog";
import { MessageDeletionToolbar } from "./_components/message-deletion-toolbar";
import { TurnTimelineRail } from "./_components/turn-timeline-rail";

// fmtBytes renders a human file size for attachment chips (mirrors transcript.tsx).
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

// fmtDuration renders an elapsed milliseconds span compactly (90s → 1m30s).
function fmtDuration(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, "0")}m`;
}

// HISTORY_PAGE is how many steps one history page loads: the latest page on open,
// then one more page each time the user scrolls to the top. Kept modest so a long
// thread stays snappy (only ~a page of rows is in the DOM until you scroll up).
const HISTORY_PAGE = 200;
const CONVERSATION_LIST_PAGE = 100;

// Which agent groups the user has collapsed in the left rail. Persisted so the
// rail looks the same after a reload; unknown keys are harmless (a deleted agent
// simply never renders a group again).
const COLLAPSED_AGENTS_KEY = "artex.chat.collapsed-agents";

function conversationIsPinned(conversation: Conversation): boolean {
  return conversation.pinned ?? Boolean(conversation.pinned_at);
}

// AgentGroup is one collapsible section of the left rail: all unpinned
// conversations of a single agent, newest activity first.
interface AgentGroup {
  key: string;
  name: string;
  conversations: Conversation[];
  runningCount: number;
}

// groupByAgent buckets conversations by agent, preserving the incoming order
// both inside a group and across groups. The server already sorts by updated_at
// DESC, so first-appearance order == most-recently-active group first.
function groupByAgent(conversations: Conversation[], agentByKey: Map<string, Agent>): AgentGroup[] {
  const groups = new Map<string, AgentGroup>();
  for (const conversation of conversations) {
    let group = groups.get(conversation.agent_key);
    if (!group) {
      group = {
        key: conversation.agent_key,
        name: agentByKey.get(conversation.agent_key)?.name || conversation.agent_key,
        conversations: [],
        runningCount: 0,
      };
      groups.set(conversation.agent_key, group);
    }
    group.conversations.push(conversation);
    if (conversation.running) group.runningCount++;
  }
  return [...groups.values()];
}

// LiveBadge is the small pulsing "live" chip reused from the task's main-agent
// console — shown while a turn is streaming.
function LiveBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
      <span className="size-1 animate-pulse rounded-full bg-blue-500" />
      Live
    </span>
  );
}

interface QueuedChatMessage {
  id: number;
  text: string;
  attachments: ChatAttachment[];
  createdAt: number;
  urgent?: boolean;
}

// Composer is the shared bottom input (textarea grows to a cap, Enter sends or
// queues while running, Shift+Enter newlines, Alt+Enter interrupts & sends now).
function Composer({
  value,
  onChange,
  onSend,
  onSendImmediate,
  disabled,
  placeholder,
  leftSlot,
  running,
  onStop,
  stopDisabled,
  attachments,
  onPickFiles,
  onPickFolder,
  onAttachWorkspace,
  onRemoveAttachment,
  uploading,
  allowBtw,
  queuedMessages,
  onSendQueuedNow,
  onEditQueued,
  onRemoveQueued,
  onClearQueue,
  interrupting,
  queuePaused,
  onResumeQueue,
  promptHistory,
  computerUsePanelOpen,
  onToggleComputerUsePanel,
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  onSendImmediate?: () => void;
  disabled: boolean;
  placeholder: string;
  leftSlot?: React.ReactNode;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
  // Upload method 1: the paperclip button + attachment chip preview only appear when onPickFiles is provided.
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onPickFolder?: (folderName: string, files: File[]) => void;
  onAttachWorkspace?: (workspacePath: string) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  allowBtw?: boolean;
  queuedMessages?: QueuedChatMessage[];
  onSendQueuedNow?: (id: number) => void;
  onEditQueued?: (id: number) => void;
  onRemoveQueued?: (id: number) => void;
  onClearQueue?: () => void;
  interrupting?: boolean;
  queuePaused?: boolean;
  onResumeQueue?: () => void;
  promptHistory?: string[];
  computerUsePanelOpen?: boolean;
  onToggleComputerUsePanel?: () => void;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);
  const [wsOpen, setWsOpen] = React.useState(false);
  const [wsLoading, setWsLoading] = React.useState(false);
  const [wsFolders, setWsFolders] = React.useState<
    { name: string; path: string; group: string; file_count: number; total_bytes: number }[]
  >([]);
  const [policyOpen, setPolicyOpen] = React.useState(false);
  const [scanMode, setScanMode] = React.useState("full");
  const [scanEngine, setScanEngine] = React.useState<"chat" | "quick" | "deep">("deep");
  const [quickGates, setQuickGates] = React.useState<string[]>([]);
  const [bundleId, setBundleId] = React.useState<number>(0);
  const [bundles, setBundles] = React.useState<{ id: number; name: string; test_policy: string; auth_type: string }[]>([]);
  const [activeTaskId, setActiveTaskId] = React.useState<number>(0);
  const [complianceTemplate, setComplianceTemplate] = React.useState("adaptive_hunter");
  const [complianceCategories, setComplianceCategories] = React.useState<string[]>([]);
  const [complianceTemplates, setComplianceTemplates] = React.useState<
    {
      id: string;
      name: string;
      subtitle: string;
      badge: string;
      mode: "adaptive" | "standard";
      builtin: boolean;
      description: string;
      item_count: number;
      categories: { name: string; count: number }[];
    }[]
  >([]);
  const [uploadingChecklist, setUploadingChecklist] = React.useState(false);
  const [showUploadFormat, setShowUploadFormat] = React.useState(false);
  const checklistUploadRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  // The send key binding comes from system settings (localStorage); Enter sends by default.
  const sendMode = useChatSendMode();

  const refreshPolicyState = React.useCallback(async () => {
    try {
      const [ctx, bRes, tRes] = await Promise.all([
        api.sharedContext().catch(() => null),
        api.enterpriseListBundles().catch(() => ({ ok: false, bundles: [] })),
        fetch("/model-studio-api/compliance/templates", { cache: "no-store" })
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null),
      ]);
      if (ctx?.scan_mode) setScanMode(ctx.scan_mode);
      if (ctx?.scan_engine === "chat" || ctx?.scan_engine === "quick" || ctx?.scan_engine === "deep") setScanEngine(ctx.scan_engine);
      if (Array.isArray(ctx?.quick_gates)) setQuickGates(ctx.quick_gates);
      if (ctx?.bundle_id != null) setBundleId(Number(ctx.bundle_id) || 0);
      if (ctx?.task_id != null) setActiveTaskId(Number(ctx.task_id) || 0);
      if (ctx?.compliance_template) setComplianceTemplate(ctx.compliance_template);
      if (Array.isArray(ctx?.compliance_categories)) setComplianceCategories(ctx.compliance_categories);
      setBundles(bRes.bundles ?? []);
      if (tRes?.ok && Array.isArray(tRes.templates)) {
        setComplianceTemplates(tRes.templates);
      }
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void refreshPolicyState();
  }, [refreshPolicyState]);

  async function applyCompliancePolicy(nextTemplate: string, nextCategories: string[]) {
    setComplianceTemplate(nextTemplate);
    setComplianceCategories(nextCategories);
    try {
      const saved = await api.setSharedContext({
        compliance_template: nextTemplate,
        compliance_categories: nextCategories,
        source: "compliance_policy",
      });
      const tid = Number(saved?.task_id || activeTaskId || 0);
      if (tid > 0) {
        await fetch("/model-studio-api/compliance/task/apply", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            task_id: tid,
            template_id: nextTemplate,
            categories: nextCategories,
            preserve_existing: true,
          }),
        }).catch(() => null);
      }
      const tplLabel = complianceTemplates.find((t) => t.id === nextTemplate)?.name || nextTemplate;
      toast.success(
        nextTemplate === "adaptive_hunter"
          ? "สลับเป็นโหมด Adaptive Hunter (Autonomous Discovery)"
          : `เลือกมาตรฐาน ${tplLabel}${nextCategories.length > 0 ? ` (${nextCategories.length} หมวด)` : ""}`,
      );
    } catch {
      toast.error("บันทึก Assessment Policy ไม่สำเร็จ");
    }
  }

  async function handleUploadChecklistFile(file: File) {
    setUploadingChecklist(true);
    try {
      const b64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const s = String(reader.result || "");
          const idx = s.indexOf(",");
          resolve(idx >= 0 ? s.slice(idx + 1) : s);
        };
        reader.onerror = () => reject(new Error("อ่านไฟล์ไม่สำเร็จ"));
        reader.readAsDataURL(file);
      });
      const res = await fetch("/model-studio-api/compliance/templates/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: file.name.replace(/\.(csv|xlsx)$/i, ""),
          filename: file.name,
          content_b64: b64,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; error?: string; template?: { id: string; name: string; item_count: number } };
      if (!res.ok || !data.ok || !data.template) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      await refreshPolicyState();
      await applyCompliancePolicy(data.template.id, []);
      toast.success(`นำเข้า ${data.template.name} (${data.template.item_count} ข้อ) สำเร็จ`);
    } catch (err) {
      toast.error("อัปโหลด Checklist ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setUploadingChecklist(false);
    }
  }

  async function refreshWorkspaces() {
    setWsLoading(true);
    try {
      const res = await api.listChatWorkspaces();
      setWsFolders(res.folders ?? []);
    } catch {
      setWsFolders([]);
    } finally {
      setWsLoading(false);
    }
  }

  const queue = queuedMessages ?? [];
  const hasDraft = Boolean(value.trim() || atts.length > 0);
  const canQueueWhileRunning = Boolean(running && onSendImmediate);
  const historyList = promptHistory ?? [];
  const historyIdxRef = React.useRef(-1);
  const savedDraftRef = React.useRef("");

  // Reset history navigation whenever the user edits manually or clears after send.
  React.useEffect(() => {
    if (historyIdxRef.current >= 0 && value !== historyList[historyIdxRef.current]) {
      historyIdxRef.current = -1;
    }
  }, [value, historyList]);

  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    // ArrowUp on an empty composer pops the last queued prompt back for quick editing (Qwen UX).
    if (
      e.key === "ArrowUp" &&
      !value &&
      queue.length > 0 &&
      onEditQueued &&
      e.currentTarget.selectionStart === 0 &&
      e.currentTarget.selectionEnd === 0
    ) {
      e.preventDefault();
      onEditQueued(queue[queue.length - 1].id);
      return;
    }
    // ArrowUp / ArrowDown input prompt history (Qwen useInputHistory UX).
    if (
      e.key === "ArrowUp" &&
      !e.shiftKey &&
      !e.altKey &&
      !e.metaKey &&
      !e.ctrlKey &&
      historyList.length > 0 &&
      e.currentTarget.selectionStart === 0 &&
      e.currentTarget.selectionEnd === 0 &&
      (historyIdxRef.current >= 0 || !value.includes("\n"))
    ) {
      e.preventDefault();
      if (historyIdxRef.current < 0) {
        savedDraftRef.current = value;
        historyIdxRef.current = historyList.length - 1;
      } else if (historyIdxRef.current > 0) {
        historyIdxRef.current -= 1;
      }
      onChange(historyList[historyIdxRef.current] ?? "");
      return;
    }
    if (
      e.key === "ArrowDown" &&
      !e.shiftKey &&
      !e.altKey &&
      !e.metaKey &&
      !e.ctrlKey &&
      historyIdxRef.current >= 0 &&
      e.currentTarget.selectionStart === value.length &&
      e.currentTarget.selectionEnd === value.length
    ) {
      e.preventDefault();
      if (historyIdxRef.current < historyList.length - 1) {
        historyIdxRef.current += 1;
        onChange(historyList[historyIdxRef.current] ?? "");
      } else {
        historyIdxRef.current = -1;
        onChange(savedDraftRef.current);
      }
      return;
    }
    // Alt+Enter while running interrupts and sends immediately.
    if (e.key === "Enter" && e.altKey && !e.shiftKey && running && onSendImmediate && hasDraft && !(allowBtw && isBtwCommand(value))) {
      e.preventDefault();
      onSendImmediate();
      return;
    }
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    onSend();
  }
  return (
    <div className="shrink-0 border-t bg-background/80 p-3 backdrop-blur-sm">
      {queue.length > 0 && (
        <div className="mb-2.5 overflow-hidden rounded-xl border border-border/80 bg-muted/35 shadow-xs">
          <div className="flex items-center justify-between gap-2 border-b border-border/60 bg-muted/50 px-3 py-1.5 text-[11px]">
            <div className="flex items-center gap-1.5 font-medium text-foreground/90">
              {interrupting ? (
                <Loader2Icon className="size-3.5 animate-spin text-amber-500" />
              ) : (
                <ClockIcon className="size-3.5 text-primary" />
              )}
              <span>
                {interrupting
                  ? "กำลังหยุดรอบปัจจุบันเพื่อส่งข้อความทันที…"
                  : queuePaused
                    ? `Queue paused (${queue.length})`
                    : `Queued messages (${queue.length})`}
              </span>
              {!interrupting && !queuePaused && running && (
                <span className="hidden text-muted-foreground font-normal sm:inline">
                  · ส่งต่ออัตโนมัติเมื่อ Agent ทำงานเสร็จ
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {queuePaused && !running && onResumeQueue && (
                <button
                  type="button"
                  onClick={onResumeQueue}
                  className="text-[11px] font-medium text-primary transition-colors hover:underline"
                >
                  Resume queue
                </button>
              )}
              {queue.length > 1 && onClearQueue && (
                <button
                  type="button"
                  onClick={onClearQueue}
                  className="text-[11px] text-muted-foreground transition-colors hover:text-destructive"
                >
                  Clear all
                </button>
              )}
            </div>
          </div>
          <div className="divide-y divide-border/50 max-h-40 overflow-y-auto">
            {queue.map((item, idx) => (
              <div
                key={item.id}
                className={cn(
                  "group flex items-start gap-2 px-3 py-2 text-xs transition-colors hover:bg-muted/60",
                  item.urgent && "bg-amber-500/10",
                )}
              >
                <span
                  className={cn(
                    "mt-0.5 inline-flex shrink-0 items-center gap-0.5 rounded-md px-1.5 py-0.5 font-mono text-[10px] font-medium",
                    item.urgent
                      ? "bg-amber-500/20 text-amber-600 dark:text-amber-400"
                      : "bg-background/80 text-muted-foreground border border-border/60",
                  )}
                >
                  {item.urgent ? (
                    <>
                      <ZapIcon className="size-2.5" />
                      Next
                    </>
                  ) : (
                    `#${idx + 1}`
                  )}
                </span>
                <div className="min-w-0 flex-1">
                  <p
                    className="line-clamp-2 break-words text-foreground/90 leading-snug"
                    title={item.text || `${item.attachments.length} attachment(s)`}
                  >
                    {item.text || <span className="italic text-muted-foreground">(แนบไฟล์อย่างเดียว)</span>}
                  </p>
                  {item.attachments.length > 0 && (
                    <div className="mt-1 flex flex-wrap gap-1">
                      {item.attachments.map((att) => (
                        <span
                          key={att.path}
                          className="inline-flex items-center gap-1 rounded bg-background/80 px-1.5 py-0.5 text-[10px] text-muted-foreground border border-border/50"
                        >
                          <PaperclipIcon className="size-2.5" />
                          <span className="max-w-[140px] truncate">{att.name}</span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {onSendQueuedNow && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={interrupting && item.urgent}
                      onClick={() => onSendQueuedNow(item.id)}
                      title="หยุดรอบปัจจุบันแล้วส่งข้อความนี้ทันที (Send immediately)"
                      className="h-6 gap-1 rounded-md px-2 text-[11px] font-medium text-amber-600 hover:bg-amber-500/15 hover:text-amber-700 dark:text-amber-400 dark:hover:text-amber-300"
                    >
                      <ZapIcon className="size-3" />
                      <span className="hidden sm:inline">Send now</span>
                    </Button>
                  )}
                  {onEditQueued && (
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      onClick={() => onEditQueued(item.id)}
                      title="ดึงกลับไปแก้ไข (Edit)"
                      className="size-6 text-muted-foreground hover:text-foreground"
                    >
                      <PencilIcon className="size-3" />
                    </Button>
                  )}
                  {onRemoveQueued && (
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      onClick={() => onRemoveQueued(item.id)}
                      title="ลบออกจากคิว (Remove)"
                      className="size-6 text-muted-foreground hover:text-destructive"
                    >
                      <XIcon className="size-3" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs"
              title={a.path}
            >
              {a.path.startsWith("/workspace") ? (
                <FolderOpenIcon className="size-3 shrink-0 text-foreground" />
              ) : (
                <PaperclipIcon className="size-3 shrink-0 text-primary" />
              )}
              <span className="max-w-[200px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{fmtBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="ml-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => onRemoveAttachment(a.path)}
                  title="Remove"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      <div className="rounded-xl border bg-card/60 p-2 shadow-xs transition-shadow focus-within:border-ring focus-within:ring-1 focus-within:ring-ring/40">
        <MentionTextarea
          className="max-h-40 min-h-10 w-full resize-none border-0 bg-transparent px-1.5 py-1 text-sm shadow-none focus-visible:ring-0"
          rows={1}
          placeholder={placeholder}
          value={value}
          disabled={disabled && !canQueueWhileRunning && !(running && allowBtw)}
          onValueChange={onChange}
          onKeyDown={onKeyDown}
        />
        <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1.5 border-t border-border/50 pt-1.5">
          <div className="flex min-w-0 flex-wrap items-center gap-1">
            {leftSlot ? <div className="shrink-0">{leftSlot}</div> : null}
            {onPickFiles && (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    // A FileList is live-bound to the input element: snapshot it into an array first, then clear value,
                    // otherwise the async onPickFiles (which may need to create a conversation first in draft mode) resumes with an empty list.
                    const picked = Array.from(e.target.files ?? []);
                    e.target.value = ""; // allow re-picking the same file
                    if (picked.length > 0) onPickFiles(picked);
                  }}
                />
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-7"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={disabled || uploading}
              title="แนบไฟล์หรือรูปภาพ (Upload files & images — Native Multimodal)"
            >
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        {onPickFolder && (
          <>
            <input
              ref={folderInputRef}
              type="file"
              multiple
              className="hidden"
              {...({ webkitdirectory: "", directory: "" } as React.InputHTMLAttributes<HTMLInputElement>)}
              onChange={(e) => {
                const picked = Array.from(e.target.files ?? []);
                e.target.value = "";
                if (picked.length > 0) {
                  const firstRel = (picked[0] as File & { webkitRelativePath?: string }).webkitRelativePath || "";
                  const folderName = firstRel.includes("/") ? firstRel.split("/")[0] : "uploaded-folder";
                  onPickFolder(folderName, picked);
                }
              }}
            />
            <Button
              size="icon"
              variant="ghost"
              className="size-7"
              onClick={() => folderInputRef.current?.click()}
              disabled={disabled || uploading}
              title="อัปโหลดทั้งโฟลเดอร์เข้า Shared /workspace"
            >
              <FolderUpIcon className="size-3.5" />
            </Button>
          </>
        )}
        {onAttachWorkspace && (
          <Popover
            open={wsOpen}
            onOpenChange={(v) => {
              setWsOpen(v);
              if (v) void refreshWorkspaces();
            }}
          >
            <PopoverTrigger asChild>
              <Button
                size="icon"
                variant="ghost"
                className="size-7"
                disabled={disabled || uploading}
                title="เลือกโฟลเดอร์จาก Shared /workspace"
              >
                <FolderOpenIcon className="size-3.5" />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="start" className="w-80 p-2">
              <div className="mb-1.5 flex items-center justify-between px-1">
                <span className="font-medium text-xs">Shared /workspace Folders</span>
                <button
                  type="button"
                  onClick={() => void refreshWorkspaces()}
                  className="text-muted-foreground hover:text-foreground text-[11px]"
                >
                  Refresh
                </button>
              </div>
              {wsLoading ? (
                <div className="flex items-center justify-center py-6 text-muted-foreground text-xs">
                  <Loader2Icon className="mr-1.5 size-3.5 animate-spin" /> กำลังโหลดโฟลเดอร์...
                </div>
              ) : wsFolders.length === 0 ? (
                <div className="py-4 text-center text-muted-foreground text-xs">
                  ยังไม่มีโฟลเดอร์ใน /workspace — กดปุ่มอัปโหลดโฟลเดอร์ข้างๆ เพื่อเพิ่มได้เลย
                </div>
              ) : (
                <div className="max-h-60 space-y-1 overflow-y-auto">
                  {wsFolders.map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      onClick={() => {
                        setWsOpen(false);
                        onAttachWorkspace(f.path);
                      }}
                      className="flex w-full items-center justify-between gap-2 rounded-md border border-transparent px-2 py-1.5 text-left text-xs hover:border-border hover:bg-muted/60"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium text-foreground">{f.name}</div>
                        <div className="truncate font-mono text-[10px] text-muted-foreground">{f.path}</div>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                        {f.file_count} files · {fmtBytes(f.total_bytes)}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </PopoverContent>
          </Popover>
        )}
        <Popover
          open={policyOpen}
          onOpenChange={(v) => {
            setPolicyOpen(v);
            if (v) void refreshPolicyState();
          }}
        >
          <PopoverTrigger asChild>
            <Button
              size="sm"
              variant={scanEngine === "chat" || scanEngine === "quick" || complianceTemplate !== "adaptive_hunter" || scanMode !== "full" || bundleId > 0 ? "secondary" : "outline"}
              disabled={disabled}
              className="h-7 shrink-0 gap-1.5 px-2 text-[11px]"
              title="Chat Mode / Scan Engine (Chat Only · Quick Scan · Deep Scan), Assessment Template & Context Bundle"
            >
              {scanEngine === "chat" ? (
                <MessageSquareIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : scanEngine === "quick" ? (
                <ZapIcon className="size-3.5 text-sky-500" />
              ) : complianceTemplate === "adaptive_hunter" ? (
                <ZapIcon className="size-3.5 text-amber-500" />
              ) : (
                <ShieldCheckIcon className="size-3.5 text-emerald-500" />
              )}
              <span className="hidden max-w-[185px] truncate sm:inline">
                {scanEngine === "chat"
                  ? "Chat Only · ไม่สร้าง Task"
                  : `${scanEngine === "quick" ? "Quick Scan" : "Deep Scan"} · ${complianceTemplates.find((t) => t.id === complianceTemplate)?.name ||
                  (complianceTemplate === "adaptive_hunter" ? "Adaptive Hunter" : complianceTemplate)
                  }`}
              </span>
              <SlidersHorizontalIcon className="size-3 opacity-60" />
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-96 space-y-3 p-3 text-xs">
            <div className="flex items-center justify-between">
              <div className="font-medium text-foreground">Chat Mode & Scan Engine Policy</div>
              <Badge
                variant={scanEngine === "chat" ? "secondary" : scanEngine === "quick" ? "default" : complianceTemplate === "adaptive_hunter" ? "outline" : "secondary"}
                className="h-4 px-1.5 text-[10px]"
              >
                {scanEngine === "chat"
                  ? "Chat Only"
                  : scanEngine === "quick"
                    ? "Quick Scan"
                    : (complianceTemplates.find((t) => t.id === complianceTemplate)?.badge || "Deep Scan")}
              </Badge>
            </div>

            {/* 0. 3-Mode Chat / Scan Engine Selector: Chat Only vs Quick Scan vs Deep Scan */}
            <div className="grid gap-1.5">
              <span className="text-[11px] text-muted-foreground">โหมดการทำงาน (Chat Only / Scan Engine)</span>
              <div className="grid grid-cols-3 gap-1 rounded-lg border bg-muted/30 p-1">
                {(
                  [
                    { id: "chat", label: "Chat Only", sub: "แชท · ไม่สร้าง Task" },
                    { id: "quick", label: "Quick Scan", sub: "เร็ว · Gate Pipeline" },
                    { id: "deep", label: "Deep Scan", sub: "AI เชิงลึกเต็มรูปแบบ" },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setScanEngine(opt.id);
                      void api
                        .setSharedContext({ scan_engine: opt.id, source: "chat_policy" })
                        .then(() => toast.success(`สลับเป็นโหมด ${opt.label} แล้ว`))
                        .catch(() => { });
                    }}
                    className={cn(
                      "rounded-md px-2 py-1.5 text-left transition-colors",
                      scanEngine === opt.id
                        ? "bg-foreground text-background shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <div className="font-medium text-[11px] leading-tight">{opt.label}</div>
                    <div className={cn("text-[9px] leading-tight", scanEngine === opt.id ? "text-background/75" : "text-muted-foreground")}>
                      {opt.sub}
                    </div>
                  </button>
                ))}
              </div>
              {scanEngine === "chat" ? (
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-2 text-[10px] text-muted-foreground">
                  <div className="font-medium text-foreground">ล็อกโหมดคุย / เช็คเร็ว (ไม่สร้าง Task อัตโนมัติ)</div>
                  <p className="mt-0.5 leading-relaxed">
                    เหมาะสำหรับถามตอบหรือเช็คค่าเฉพาะจุด (เช่น HTTP Header, TLS, DNS แปปเดียว) โดยไม่เปิด Task และไม่ยิงสแกนเป้าหมาย
                    หากต้องการสั่งสแกนทันที พิมพ์ <code className="rounded bg-background px-1">/scan &lt;url&gt;</code>,{" "}
                    <code className="rounded bg-background px-1">/quickscan &lt;url&gt;</code> หรือ{" "}
                    <code className="rounded bg-background px-1">/deepscan &lt;url&gt;</code>
                  </p>
                </div>
              ) : (
                <p className="text-[9.5px] text-muted-foreground">
                  ยึดตามโหมดที่เลือกโดยตรง (ปิด Auto-Detect): เมื่อส่ง URL/IP หรือแนบไฟล์ในโหมด {scanEngine === "quick" ? "Quick Scan" : "Deep Scan"} ระบบจะสร้าง Task และเริ่มสแกนทันที — หากต้องการแค่คุยหรือเช็คเบื้องต้น ให้สลับเป็น <span className="font-medium text-foreground">Chat Only</span>
                </p>
              )}
              {scanEngine === "quick" && (
                <div className="space-y-1 rounded-lg border bg-muted/20 p-2">
                  <div className="flex items-center justify-between text-[10px]">
                    <span className="font-medium text-foreground">
                      Quick Scan Gates ({quickGates.length === 0 ? "อัตโนมัติตาม Template" : `${quickGates.length} ด่าน`})
                    </span>
                    {quickGates.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setQuickGates([]);
                          void api.setSharedContext({ scan_engine: "quick", quick_gates: [], source: "quick_gates_policy" }).catch(() => { });
                        }}
                        className="text-primary hover:underline"
                      >
                        อัตโนมัติ
                      </button>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {[
                      { id: "G1", label: "G1 Reachability" },
                      { id: "G2", label: "G2 Discovery" },
                      { id: "G3", label: "G3 Auth" },
                      { id: "G4", label: "G4 Config/Headers" },
                      { id: "G5", label: "G5 Input/CSRF" },
                      { id: "G6", label: "G6 Access/API" },
                    ].map((g) => {
                      const active = quickGates.includes(g.id);
                      return (
                        <button
                          key={g.id}
                          type="button"
                          onClick={() => {
                            const next = active ? quickGates.filter((x) => x !== g.id) : [...quickGates, g.id];
                            setQuickGates(next);
                            void api
                              .setSharedContext({ scan_engine: "quick", quick_gates: next, source: "quick_gates_policy" })
                              .catch(() => { });
                          }}
                          className={cn(
                            "rounded border px-1.5 py-0.5 text-[10px] transition-colors",
                            active
                              ? "border-primary bg-primary text-primary-foreground"
                              : "border-border bg-background text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {g.label}
                        </button>
                      );
                    })}
                  </div>
                  <p className="text-[9.5px] text-muted-foreground">
                    ใช้โมเดลเดี่ยวที่ตั้งไว้ใน Model Studio → Quick Scan · Single Model (ถ้าด่านใดติด WAF/Error จะบันทึกตามสภาพแล้วให้คุณเลือกซ้ำหรือยกระดับเป็น Deep Scan)
                  </p>
                </div>
              )}
            </div>

            {/* 1. Assessment Standard / Policy Selector (Adaptive Hunter vs OWASP WSTG / Top 10 / Custom) */}
            <div className="grid gap-1.5">
              <span className="text-[11px] text-muted-foreground">Assessment Template</span>
              <Select
                value={complianceTemplate}
                onValueChange={(v) => {
                  void applyCompliancePolicy(v, []);
                }}
              >
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {complianceTemplates.length > 0 ? (
                    complianceTemplates.map((tpl) => (
                      <SelectItem key={tpl.id} value={tpl.id}>
                        {tpl.name} {tpl.item_count > 0 ? `(${tpl.item_count} ข้อ)` : "· Autonomous"}
                      </SelectItem>
                    ))
                  ) : (
                    <>
                      <SelectItem value="adaptive_hunter">Adaptive Hunter · Autonomous</SelectItem>
                      <SelectItem value="owasp_wstg_v42">OWASP WSTG v4.2 (97 ข้อ)</SelectItem>
                      <SelectItem value="owasp_top10_2021">OWASP Top 10:2021 (10 ข้อ)</SelectItem>
                      <SelectItem value="owasp_api_2023">OWASP API Top 10:2023 (10 ข้อ)</SelectItem>
                    </>
                  )}
                </SelectContent>
              </Select>
              {(() => {
                const curTpl = complianceTemplates.find((t) => t.id === complianceTemplate);
                if (!curTpl) return null;
                return (
                  <div className="space-y-1.5">
                    <p className="text-[10px] leading-relaxed text-muted-foreground">{curTpl.description}</p>
                    {curTpl.mode === "standard" && curTpl.categories && curTpl.categories.length > 1 && (
                      <div className="space-y-1 rounded-lg border bg-muted/30 p-2">
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="font-medium text-foreground">
                            ขอบเขตหมวดตรวจ ({complianceCategories.length === 0 ? `All ${curTpl.categories.length}` : `${complianceCategories.length} selected`})
                          </span>
                          {complianceCategories.length > 0 && (
                            <button
                              type="button"
                              onClick={() => void applyCompliancePolicy(complianceTemplate, [])}
                              className="text-primary hover:underline"
                            >
                              เลือกทั้งหมด
                            </button>
                          )}
                        </div>
                        <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto">
                          {curTpl.categories.map((cat) => {
                            const selected = complianceCategories.includes(cat.name);
                            return (
                              <button
                                key={cat.name}
                                type="button"
                                onClick={() => {
                                  const next = selected
                                    ? complianceCategories.filter((c) => c !== cat.name)
                                    : [...complianceCategories, cat.name];
                                  void applyCompliancePolicy(complianceTemplate, next);
                                }}
                                className={cn(
                                  "rounded border px-1.5 py-0.5 text-[10px] transition-colors",
                                  selected
                                    ? "border-primary bg-primary text-primary-foreground"
                                    : "border-border bg-background text-muted-foreground hover:text-foreground",
                                )}
                              >
                                {cat.name.replace(" Testing", "")} ({cat.count})
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}
              <input
                ref={checklistUploadRef}
                type="file"
                accept=".csv,.xlsx"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) void handleUploadChecklistFile(f);
                }}
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={uploadingChecklist}
                onClick={() => checklistUploadRef.current?.click()}
                className="h-7 justify-start gap-1.5 text-[11px]"
              >
                {uploadingChecklist ? <Loader2Icon className="size-3 animate-spin" /> : <UploadIcon className="size-3" />}
                <span>Upload Custom Checklist (.csv / .xlsx)</span>
              </Button>
              <div className="flex flex-wrap items-center justify-between gap-1 text-[10px]">
                <button
                  type="button"
                  onClick={() => setShowUploadFormat((v) => !v)}
                  className="inline-flex items-center gap-1 text-primary hover:underline"
                >
                  <HelpCircleIcon className="size-3" />
                  <span>{showUploadFormat ? "ซ่อนรูปแบบไฟล์" : "ดูรูปแบบไฟล์ (.csv / .xlsx)"}</span>
                </button>
                <div className="flex items-center gap-2 text-muted-foreground">
                  <a
                    href="/model-studio-api/compliance/templates/sample?style=flat"
                    className="inline-flex items-center gap-0.5 hover:text-foreground hover:underline"
                  >
                    <DownloadIcon className="size-2.5" />
                    <span>ตัวอย่าง Flat</span>
                  </a>
                  <a
                    href="/model-studio-api/compliance/templates/sample?style=wstg"
                    className="inline-flex items-center gap-0.5 hover:text-foreground hover:underline"
                  >
                    <DownloadIcon className="size-2.5" />
                    <span>ตัวอย่าง WSTG</span>
                  </a>
                </div>
              </div>
              {showUploadFormat && (
                <div className="rounded-md border bg-muted/40 p-2 text-[10px] space-y-1 text-muted-foreground">
                  <div className="font-medium text-foreground">
                    รองรับ .csv (UTF-8) และ .xlsx (อ่าน Sheet แรก)
                  </div>
                  <div>
                    <span className="font-medium text-foreground">1) Flat Table (แนะนำ — ASVS/NIST/ISO):</span>{" "}
                    <code className="rounded bg-background px-1">Test ID, Category, Test Name, Objectives</code> หรือ 3 คอลัมน์{" "}
                    <code className="rounded bg-background px-1">Category, Test Name, Objectives</code>
                  </div>
                  <div>
                    <span className="font-medium text-foreground">2) WSTG Grouped:</span>{" "}
                    แถวหัวหมวด <code className="rounded bg-background px-1">&lt;Category&gt;, Test Name, Objectives</code>{" "}
                    ตามด้วยแถวรายการ <code className="rounded bg-background px-1">&lt;Test ID&gt;, &lt;Name&gt;, &lt;Objectives&gt;</code>
                  </div>
                  <div>
                    <span className="font-medium text-foreground">Test ID:</span>{" "}
                    ขึ้นต้นด้วยตัวอักษร ยาว 3-25 ตัว เช่น <code>WSTG-INFO-01</code>, <code>ASVS-2.1.1</code>, <code>NIST-AC-2</code>, <code>ISO-A.8.28</code>
                  </div>
                </div>
              )}
            </div>

            <div className="border-t pt-2 grid gap-1.5">
              <span className="text-[11px] text-muted-foreground">Scan Operation Mode</span>
              <Select
                value={scanMode}
                onValueChange={(v) => {
                  setScanMode(v);
                  void api
                    .setSharedContext({ scan_mode: v, source: "chat_policy" })
                    .then(() => toast.success(`ตั้งค่า Scan Mode เป็น ${v}`))
                    .catch(() => { });
                }}
              >
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="full">Full (Explore + Test)</SelectItem>
                  <SelectItem value="explore_only">Explore Only (Save Baseline)</SelectItem>
                  <SelectItem value="test_only">Test Only (Skip Recon)</SelectItem>
                  <SelectItem value="retest">Re-Test (Verify Fixes)</SelectItem>
                  <SelectItem value="report_only">Report Only (No Scan)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <span className="text-[11px] text-muted-foreground">Auth / OpenAPI / Postman Bundle</span>
              <Select
                value={String(bundleId)}
                onValueChange={(v) => {
                  const idNum = Number(v);
                  setBundleId(idNum);
                  void api
                    .enterpriseAttachBundle({ bundle_id: idNum })
                    .then(() => toast.success(idNum > 0 ? "ผูก Scan Bundle สำเร็จ" : "ยกเลิกการผูก Bundle แล้ว"))
                    .catch(() => { });
                }}
              >
                <SelectTrigger className="h-8 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">— ไม่ผูก Bundle —</SelectItem>
                  {bundles.map((b) => (
                    <SelectItem key={b.id} value={String(b.id)}>
                      {b.name} ({b.auth_type} · {b.test_policy})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <span className="text-[10px] text-muted-foreground">
                จัดการหรือสร้าง Bundle ใหม่ได้ที่แท็บ Governance ในหน้า Task Detail
              </span>
            </div>
          </PopoverContent>
        </Popover>
        <ComputerUseComposerButton
          panelOpen={computerUsePanelOpen}
          onTogglePanel={onToggleComputerUsePanel}
        />
          </div>
          <div className="ml-auto flex shrink-0 items-center gap-1">
            {running && allowBtw && isBtwCommand(value) ? (
              <Button size="icon" className="size-7 rounded-lg" onClick={onSend} aria-label="Send side question" title="Send side question">
                <ArrowUpIcon className="size-3.5" />
              </Button>
            ) : running && onSendImmediate && hasDraft ? (
              <div className="flex shrink-0 items-center gap-1">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={onSend}
                  title="เข้าคิวส่งอัตโนมัติเมื่อ Agent ทำงานเสร็จ (Enter)"
                  className="h-7 gap-1 rounded-lg px-2 text-[11px] font-medium"
                >
                  <ClockIcon className="size-3" />
                  <span className="hidden sm:inline">Queue</span>
                </Button>
                <Button
                  type="button"
                  size="sm"
                  onClick={onSendImmediate}
                  disabled={interrupting}
                  title="หยุดรอบปัจจุบันแล้วส่งข้อความนี้ทันที (Alt+Enter)"
                  className="h-7 gap-1 rounded-lg bg-amber-600 px-2 text-[11px] font-medium text-white hover:bg-amber-700 dark:bg-amber-500 dark:text-slate-950 dark:hover:bg-amber-400"
                >
                  {interrupting ? <Loader2Icon className="size-3 animate-spin" /> : <ZapIcon className="size-3" />}
                  <span className="hidden sm:inline">Send now</span>
                </Button>
              </div>
            ) : null}
            {running ? (
              // while a run is in flight keep a crisp stop button right beside queue/send-now.
              <Button size="icon" variant="destructive" className="size-7 rounded-lg" onClick={onStop} disabled={stopDisabled} title="Stop this run">
                <Square className="size-3 fill-current" />
              </Button>
            ) : (
              <Button
                size="icon"
                className="size-7 rounded-lg"
                onClick={onSend}
                disabled={disabled || !hasDraft}
                title="Send message"
                aria-label="Send message"
              >
                <ArrowUpIcon className="size-3.5" />
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// LLMProfileRow shows the active LLM config below the composer and lets the user
// switch it via a Popover. `selected` is the profile id or null for default.
function LLMProfileRow({
  profiles,
  selected,
  onChange,
  disabled,
  rightSlot,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current ? current.name : `Default${activeDefault ? ` (${activeDefault.name})` : ""}`;

  return (
    <div className="flex min-w-0 shrink-0 items-center gap-1 px-1 pt-0.5 pb-1">
      <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
      <span className="truncate text-muted-foreground/70 text-xs" title={label}>
        {label}
      </span>
      <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            className="flex shrink-0 items-center gap-0.5 text-primary text-xs hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            Change
            <ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-1">
          <p className="text-muted-foreground px-2 py-1 text-[11px] font-medium">Select an LLM profile</p>
          {/* default option */}
          <button
            type="button"
            onClick={() => {
              onChange(null);
              setOpen(false);
            }}
            className={cn(
              "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
              selected == null && "bg-accent",
            )}
          >
            <span className="text-sm">Default{activeDefault ? ` (${activeDefault.name})` : ""}</span>
            {activeDefault && (
              <span className="text-muted-foreground text-[11px]">
                {activeDefault.format} · {activeDefault.model}
              </span>
            )}
          </button>
          {profiles.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                onChange(Number(p.id));
                setOpen(false);
              }}
              className={cn(
                "flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-accent",
                selected === Number(p.id) && "bg-accent",
              )}
            >
              <span className="text-sm">{p.name}</span>
              <span className="text-muted-foreground text-[11px]">
                {p.format} · {p.model}
              </span>
            </button>
          ))}
        </PopoverContent>
      </Popover>
      {rightSlot}
    </div>
  );
}

// DraftChat is the default right-pane view: a fresh chat (agent picker in the
// header, centered empty state, composer) with NO conversation created yet. The
// conversation is created lazily on the first send (ChatGPT-style), then the
// parent switches to the real ChatView.
function DraftChat({
  agents,
  profiles,
  onStarted,
}: {
  agents: Agent[];
  profiles: LLMProfile[];
  onStarted: (c: Conversation, pending?: { input?: string; attachments?: ChatAttachment[] }) => void;
}) {
  const [agentKey, setAgentKey] = React.useState("");
  const [llmProfileId, setLlmProfileId] = React.useState<number | null>(null);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [draftComputerUseOpen, setDraftComputerUseOpen] = React.useState(false);
  React.useEffect(() => {
    if (!agentKey && agents.some((a) => a.key === "auto")) setAgentKey("auto");
  }, [agentKey, agents]);

  const agent = agents.find((a) => a.key === agentKey);

  async function send() {
    const msg = input.trim();
    if (!msg || !agentKey || sending) return;
    setSending(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      await api.sendConversationMessage(c.id, msg);
      onStarted(c);
    } catch (e) {
      toast.error("Send failed: " + (e as Error).message);
      setSending(false);
    }
  }

  // Attachments need a conversation to own the uploads dir (sessions/conv-<id>/),
  // and a draft has none yet — so picking a file CREATES the conversation, uploads
  // into it, then hands off to ChatView carrying the typed text + attachments (the
  // user sends from there). Mirrors the task main-agent console's upload, adapted to
  // the ChatGPT-style lazy-create flow.
  async function pickFiles(files: File[]) {
    if (files.length === 0 || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const c = await api.createConversation(agentKey, "", llmProfileId);
      const r = await api.chatUpload("session", `conv-${c.id}`, files);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      toast.error("Upload failed: " + (e as Error).message);
      setUploading(false);
    }
  }

  async function pickFolder(folderName: string, files: File[]) {
    if (files.length === 0 || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const c = await api.createConversation(agentKey, `Audit: ${folderName}`, llmProfileId);
      const r = await api.chatUploadFolder("session", `conv-${c.id}`, folderName, files);
      toast.success(`อัปโหลดโฟลเดอร์ "${folderName}" เข้า Shared /workspace สำเร็จ`);
      onStarted(c, { input, attachments: r.attachments });
    } catch (e) {
      toast.error("Folder upload failed: " + (e as Error).message);
      setUploading(false);
    }
  }

  async function attachWorkspace(wsPath: string) {
    if (!wsPath || !agentKey || uploading || sending) return;
    setUploading(true);
    try {
      const folderLabel = wsPath.split("/").filter(Boolean).pop() || "workspace";
      const c = await api.createConversation(agentKey, `Workspace: ${folderLabel}`, llmProfileId);
      const r = await api.attachChatWorkspace(wsPath, c.id);
      toast.success(`เชื่อมโฟลเดอร์ ${wsPath} เข้าสู่ Shared /workspace แล้ว`);
      onStarted(c, { input, attachments: [r.attachment] });
    } catch (e) {
      toast.error("Attach workspace failed: " + (e as Error).message);
      setUploading(false);
    }
  }

  const agentPicker = (
    <Select value={agentKey} onValueChange={setAgentKey}>
      <SelectTrigger className="w-full sm:w-40">
        <SelectValue placeholder="Select an agent…" />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key}>
              <span className="flex items-center gap-2">
                <Bot className="size-3.5" />
                {a.name}
                {!a.builtin && (
                  <Badge variant="outline" className="px-1 py-0 text-[9px]">
                    Custom
                  </Badge>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  return (
    <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {/* empty / landing state fills the panel */}
        <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-4 text-center">
          <div className="bg-primary/10 flex size-12 items-center justify-center rounded-full">
            <Bot className="text-primary size-6" />
          </div>
          <div className="text-sm font-medium">Start a conversation with "{agent?.name ?? "Agent"}"</div>
          {agent?.description && <p className="text-muted-foreground max-w-md text-xs">{agent.description}</p>}
        </div>

        <Composer
          value={input}
          onChange={setInput}
          onSend={send}
          disabled={sending || uploading || !agentKey}
          placeholder="พิมพ์คำสั่ง URL/IP หรือแนบไฟล์/โฟลเดอร์เพื่อรันครบวงจร (Enter เพื่อส่ง)"
          leftSlot={agentPicker}
          onPickFiles={pickFiles}
          onPickFolder={pickFolder}
          onAttachWorkspace={attachWorkspace}
          uploading={uploading}
          computerUsePanelOpen={draftComputerUseOpen}
          onToggleComputerUsePanel={() => setDraftComputerUseOpen((v) => !v)}
        />
        <LLMProfileRow
          profiles={profiles}
          selected={llmProfileId}
          onChange={setLlmProfileId}
          disabled={sending || uploading}
        />
      </div>
      {draftComputerUseOpen && (
        <ComputerUsePanel
          sessionKey="default"
          agentRunning={sending}
          onClose={() => setDraftComputerUseOpen(false)}
        />
      )}
    </div>
  );
}

function PipelineMissionStrip({
  convId,
  running,
  messageCount,
}: {
  convId: number;
  running: boolean;
  messageCount: number;
}) {
  const [links, setLinks] = React.useState<ConversationLink[]>([]);
  const [syncing, setSyncing] = React.useState(false);
  const [liveSummary, setLiveSummary] = React.useState<{
    task_id: number;
    summary: string;
    source: string;
    model?: string;
    active_workers: number;
  } | null>(null);
  const [loadingSummary, setLoadingSummary] = React.useState(false);

  const loadLinks = React.useCallback(
    async (liveSS = false) => {
      try {
        const res = await api.conversationLinks(convId, liveSS);
        setLinks(res);
      } catch {
        /* best-effort strip; avoid distracting errors */
      }
    },
    [convId],
  );

  React.useEffect(() => {
    void loadLinks(true);
  }, [convId, loadLinks]);

  React.useEffect(() => {
    void loadLinks(false);
  }, [messageCount, running, loadLinks]);

  const activeTask = React.useMemo(
    () => links.find((l) => l.task_id && l.task_status === "running") ?? null,
    [links],
  );
  const activeTaskId = activeTask?.task_id ?? 0;

  const loadLiveSummary = React.useCallback(async () => {
    if (!activeTaskId) {
      setLiveSummary(null);
      return;
    }
    setLoadingSummary(true);
    try {
      const r = await fetch(
        `/model-studio-api/task/live-summary?task_id=${encodeURIComponent(String(activeTaskId))}&conv_id=${encodeURIComponent(String(convId))}`,
        { cache: "no-store" },
      );
      if (!r.ok) return;
      const data = (await r.json()) as {
        ok?: boolean;
        task_id?: number;
        summary?: string;
        source?: string;
        model?: string;
        active_workers?: number;
      };
      if (data.ok && data.summary) {
        setLiveSummary({
          task_id: data.task_id ?? activeTaskId,
          summary: data.summary,
          source: data.source ?? "llm",
          model: data.model,
          active_workers: data.active_workers ?? 0,
        });
      }
    } catch {
      /* best-effort summary */
    } finally {
      setLoadingSummary(false);
    }
  }, [activeTaskId, convId]);

  React.useEffect(() => {
    setLiveSummary(null);
    if (activeTaskId > 0) void loadLiveSummary();
  }, [activeTaskId, loadLiveSummary]);

  useSmartPoll(loadLiveSummary, 15000, { enabled: activeTaskId > 0 });

  const hasActiveMission = React.useMemo(
    () =>
      running ||
      links.some(
        (l) =>
          l.task_status === "running" ||
          l.task_status === "created" ||
          (l.scopesentry_progress !== undefined && l.scopesentry_progress < 100),
      ),
    [running, links],
  );

  useSmartPoll(() => loadLinks(true), 4500, { enabled: hasActiveMission });

  async function handleSync() {
    if (syncing) return;
    setSyncing(true);
    try {
      const r = await api.syncConversationPipeline(convId);
      if (r.links) setLinks(r.links);
      const s = r.sync?.synced ?? {};
      const total = (s.subdomain ?? 0) + (s.service ?? 0) + (s.app ?? 0) + (s.ip ?? 0);
      const vulns = r.sync?.findings_synced ?? 0;
      const linked = r.sync?.task_assets_linked ?? 0;
      toast.success(`Pipeline synced: ${total} assets, ${vulns} findings${linked > 0 ? `, ${linked} attached to task` : ""}`);
    } catch (e) {
      toast.error("Pipeline sync failed: " + (e as Error).message);
    } finally {
      setSyncing(false);
    }
  }

  if (links.length === 0) return null;

  return (
    <div className="bg-muted/25 flex min-w-0 flex-wrap items-center justify-between gap-2 border-b px-4 py-1.5 text-xs">
      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
        <span className="text-muted-foreground mr-0.5 font-medium tracking-tight">Pipeline:</span>
        {links.map((l) => (
          <React.Fragment key={l.id}>
            {l.company_id ? (
              <Link
                href="/function/assets"
                className="bg-background hover:bg-accent inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors"
                title={l.target ? `Target: ${l.target}` : "Open Target Assets & Scope"}
              >
                <GlobeIcon className="size-3 text-sky-500" />
                <span className="max-w-36 truncate font-medium">{l.company_name || l.target || `Company #${l.company_id}`}</span>
                <span className="text-muted-foreground tabular-nums">({l.company_asset_count})</span>
              </Link>
            ) : null}
            {(l.scopesentry_project_id || l.scopesentry_task_id) ? (
              <Link
                href="/scopesentry/asset-information/index"
                className="bg-background hover:bg-accent inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors"
                title={l.scopesentry_task_name ? `ScopeSentry task: ${l.scopesentry_task_name}` : "Open Recon Asset Inventory"}
              >
                <RadarIcon className="size-3 text-emerald-500" />
                <span>ScopeSentry ASM</span>
                {l.scopesentry_progress !== undefined && (
                  <span className="text-muted-foreground tabular-nums">{l.scopesentry_progress}%</span>
                )}
              </Link>
            ) : null}
            {l.task_id ? (
              <>
                <Link
                  href={`/function/tasks/detail?id=${l.task_id}`}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors",
                    l.task_status === "running"
                      ? "border-violet-500/50 bg-violet-500/10 text-violet-700 hover:bg-violet-500/20 dark:text-violet-300"
                      : "bg-background hover:bg-accent",
                  )}
                  title={l.task_description || `Open Mission Control (Main Agent + Planner + Workers) for Task #${l.task_id}`}
                >
                  <NetworkIcon className="size-3 text-violet-500" />
                  <span className="font-medium">Mission Control · Task #{l.task_id}</span>
                  {l.task_status && (
                    <Badge
                      variant={l.task_status === "running" ? "default" : "secondary"}
                      className="h-4 px-1 py-0 text-[10px] capitalize"
                    >
                      {l.task_status}
                    </Badge>
                  )}
                  <span className="text-muted-foreground tabular-nums">
                    {l.task_node_count} nodes · {l.task_asset_count} assets
                  </span>
                </Link>
                <Link
                  href="/function/findings"
                  className={cn(
                    "bg-background hover:bg-accent inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors",
                    l.task_finding_count > 0 && "border-amber-500/40 bg-amber-500/5 text-amber-600 dark:text-amber-400",
                  )}
                  title="Open Findings"
                >
                  <ShieldAlertIcon className="size-3" />
                  <span className="tabular-nums">{l.task_finding_count} findings</span>
                </Link>
                <Link
                  href={`/function/tasks/detail?id=${l.task_id}&tab=report`}
                  className="bg-background hover:bg-accent inline-flex items-center gap-1 rounded-md border px-2 py-0.5 transition-colors"
                  title={`Open Report Studio for Task #${l.task_id}`}
                >
                  <FileTextIcon className="size-3" />
                  <span>Report</span>
                </Link>
              </>
            ) : null}
          </React.Fragment>
        ))}
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-6 gap-1 px-2 text-[11px]"
        onClick={() => void handleSync()}
        disabled={syncing}
        title="Sync ScopeSentry discoveries into Assets, Tasks & Findings"
      >
        <RefreshCwIcon className={cn("size-3", syncing && "animate-spin")} />
        {syncing ? "Syncing…" : "Sync Pipeline"}
      </Button>
      {activeTask && (
        <div className="flex w-full flex-wrap items-center justify-between gap-2 rounded-md border border-violet-500/30 bg-violet-500/5 px-2.5 py-1.5 text-[11px]">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span className="size-1.5 shrink-0 animate-pulse rounded-full bg-violet-500" />
            <strong className="shrink-0 text-foreground">Task #{activeTask.task_id}</strong>
            {liveSummary && liveSummary.active_workers > 0 && (
              <Badge variant="secondary" className="h-4 shrink-0 px-1.5 py-0 text-[10px] tabular-nums">
                {liveSummary.active_workers} workers
              </Badge>
            )}
            <span className="min-w-0 flex-1 truncate text-muted-foreground" title={liveSummary?.summary || activeTask.task_description || ""}>
              {liveSummary?.summary ? (
                liveSummary.summary
              ) : loadingSummary ? (
                <span className="inline-flex items-center gap-1">
                  <Loader2Icon className="size-3 animate-spin" />
                  กำลังสรุปสถานะงานล่าสุด…
                </span>
              ) : (
                activeTask.task_description || "กำลังดำเนินการภารกิจใน Mission Control"
              )}
            </span>
            {liveSummary && (
              <span
                className="hidden shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground sm:inline"
                title={liveSummary.source === "llm" && liveSummary.model ? `สรุปโดยโมเดล ${liveSummary.model}` : "Fallback จากคำสั่งล่าสุดของผู้ใช้"}
              >
                {liveSummary.source === "llm" ? "AI สรุป" : "คำสั่งล่าสุด"}
              </span>
            )}
          </div>
          <Link
            href={`/function/tasks/detail?id=${activeTask.task_id}`}
            className="inline-flex shrink-0 items-center gap-1 rounded-md bg-violet-600 px-2 py-0.5 font-medium text-white hover:bg-violet-700"
          >
            <NetworkIcon className="size-3" />
            <span>เปิด Mission Control</span>
          </Link>
        </div>
      )}
    </div>
  );
}

// ChatView is the right pane for one conversation — mirrors the task detail's
// main-agent console: header with agent + live badge + token/duration meta, a
// scroll-stick transcript (chat mode), and the composer.
function ChatView({
  conv,
  agents,
  profiles,
  initial,
  onTitleMaybeChanged,
  onConvUpdated,
  onSelectConversation,
  onForkCreated,
}: {
  conv: Conversation;
  agents: Agent[];
  profiles: LLMProfile[];
  // pending text + already-uploaded attachments handed off from a draft that
  // created this conversation via the paperclip (consumed once, on mount).
  initial?: { input?: string; attachments?: ChatAttachment[] };
  onTitleMaybeChanged: () => void;
  onConvUpdated: () => void;
  onSelectConversation: (id: number) => void;
  onForkCreated: (forked: Conversation) => void;
}) {
  const approvalFocus = useApprovalFocus({ conversationId: conv.id });
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [turns, setTurns] = React.useState<ConversationTurnSummary[]>([]);
  const [historyReloadNonce, setHistoryReloadNonce] = React.useState(0);
  const [deleteMode, setDeleteMode] = React.useState(false);
  const [selectedTurnSeqs, setSelectedTurnSeqs] = React.useState<Set<number>>(() => new Set());
  const [deletingTurns, setDeletingTurns] = React.useState(false);
  const [searchOpen, setSearchOpen] = React.useState(false);
  const [locatedSeq, setLocatedSeq] = React.useState<number | null>(null);
  const locateTimerRef = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [activeTimelineSeq, setActiveTimelineSeq] = React.useState<number | null>(null);
  const [compactMode, setCompactMode] = React.useState(false);
  const [expandSignal, setExpandSignal] = React.useState<{ mode: "expanded" | "collapsed"; rev: number } | undefined>(undefined);
  const [showScrollToBottom, setShowScrollToBottom] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState(initial?.input ?? "");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const [queuedMessages, setQueuedMessages] = React.useState<QueuedChatMessage[]>([]);
  const [interrupting, setInterrupting] = React.useState(false);
  const [queuePaused, setQueuePaused] = React.useState(false);
  const interruptingRef = React.useRef(false);
  const drainingRef = React.useRef(false);
  const activeConvIdRef = React.useRef(conv.id);
  activeConvIdRef.current = conv.id;
  const dispatchedIdsRef = React.useRef<Set<number>>(new Set());
  const nextQueueIdRef = React.useRef(1);
  // Upload method 1: already-uploaded attachments (stored under sessions/conv-<id>/uploads/) are sent with the next message.
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>(initial?.attachments ?? []);
  const [uploading, setUploading] = React.useState(false);
  const cursorRef = React.useRef(0); // newest loaded id — incremental-tail anchor
  const earliestRef = React.useRef(0); // earliest loaded id — reverse-pagination anchor
  const hasMoreRef = React.useRef(false); // older history remains above the loaded window
  const loadingMoreRef = React.useRef(false); // guard: one scroll-up load at a time
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false); // drives the "load earlier" hint
  const agent = agents.find((a) => a.key === conv.agent_key);
  const currentProfileId = conv.llm_profile_id ?? null;
  const side = useSideQuestions(`/api/conversations/${conv.id}`);

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conv.id, id);
      onConvUpdated();
    } catch (e) {
      toast.error("Failed to switch LLM: " + (e as Error).message);
    }
  }

  // conversation-scoped detail fetcher for the reused Transcript renderer.
  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  // seq of the most-recent TodoWrite tool call (for the Todo popover); null if none.
  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const a = messages[i];
      if (a.kind === "tool_use" && a.tool === "TodoWrite") return a.seq;
    }
    return null;
  }, [messages]);

  React.useEffect(() => {
    interruptingRef.current = interrupting;
  }, [interrupting]);

  // Restore/persist queued messages per conversation in sessionStorage so switching
  // threads or refreshing the page never drops pending follow-up prompts.
  React.useEffect(() => {
    setInterrupting(false);
    setQueuePaused(false);
    drainingRef.current = false;
    dispatchedIdsRef.current.clear();
    try {
      const raw = window.sessionStorage.getItem(`malaria_chat_queue_v1_${conv.id}`);
      if (raw) {
        const parsed = JSON.parse(raw) as QueuedChatMessage[];
        if (Array.isArray(parsed)) {
          const maxId = parsed.reduce((m, item) => Math.max(m, Number(item.id) || 0), 0);
          nextQueueIdRef.current = Math.max(nextQueueIdRef.current, maxId + 1);
          setQueuedMessages(parsed.map((item) => ({ ...item, urgent: false })));
          return;
        }
      }
    } catch {
      /* ignore storage errors */
    }
    setQueuedMessages([]);
  }, [conv.id]);

  React.useEffect(() => {
    try {
      const key = `malaria_chat_queue_v1_${conv.id}`;
      if (queuedMessages.length === 0) {
        window.sessionStorage.removeItem(key);
      } else {
        window.sessionStorage.setItem(key, JSON.stringify(queuedMessages));
      }
    } catch {
      /* ignore storage errors */
    }
  }, [conv.id, queuedMessages]);

  // reset + load whenever the selected conversation changes. Load only the LATEST
  // page on open — a long thread's final answer sits at the very end, so the newest
  // page shows it immediately (issue #3: opening/refresh used to load the oldest
  // page, so the completed result was missing until another message advanced the
  // cursor). Older history streams in on scroll-up (loadEarlier below).
  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    setHasMore(false);
    setMessages([]);
    setHistoryLoaded(false);
    setRunning(false);
    setDeleteMode(false);
    setSelectedTurnSeqs(new Set());
    let live = true;
    api
      .conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages((current) => mergeActivities(r.items, current));
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items.length ? r.items[0].seq : 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning((current) => current || r.running);
        setHistoryLoaded(true);
      })
      .catch(() => {
        // A source link can retry history through its locator; ordinary chats
        // retain the existing usable empty state on a transient failure.
        if (live) setHistoryLoaded(true);
      });
    return () => {
      live = false;
    };
  }, [conv.id, historyReloadNonce]);

  // Keep the full conversation turn index synced for the right-edge timeline rail.
  const refreshTurns = React.useCallback(() => {
    api
      .conversationTurns(conv.id)
      .then((list) => {
        setTurns(list);
        if (list.length > 0) {
          setActiveTimelineSeq((cur) => (cur != null && list.some((t) => t.seq === cur) ? cur : list[list.length - 1].seq));
        } else {
          setActiveTimelineSeq(null);
        }
      })
      .catch(() => { });
  }, [conv.id]);

  React.useEffect(() => {
    refreshTurns();
  }, [refreshTurns, historyReloadNonce, running]);

  // Cmd/Ctrl+F opens in-conversation search (Qwen ConversationSearch shortcut).
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        setSearchOpen(true);
      } else if (e.key === "Escape" && deleteMode && !deletingTurns) {
        setDeleteMode(false);
        setSelectedTurnSeqs(new Set());
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [deleteMode, deletingTurns]);

  React.useEffect(() => () => clearTimeout(locateTimerRef.current), []);

  // A trigger or another tab may start a turn while this conversation is open.
  // A false list snapshot must not stop the tail before its final messages load.
  React.useEffect(() => {
    if (conv.running) setRunning(true);
  }, [conv.running]);

  // Live token-by-token reasoning/text preview streamed over SSE while a turn is running.
  const [liveStream, setLiveStream] = React.useState<{
    thinking: string;
    text: string;
    toolPreparing: string;
  }>({ thinking: "", text: "", toolPreparing: "" });
  const [liveThinkingOpen, setLiveThinkingOpen] = React.useState(true);

  // Computer Use interactive side panel state (auto-opens on first live computer_use call unless manually dismissed).
  const [computerUseOpen, setComputerUseOpen] = React.useState(false);
  const computerUseDismissedRef = React.useRef(false);
  const hasComputerUseActivity = React.useMemo(
    () =>
      liveStream.toolPreparing === "computer_use" ||
      messages.some((m) => m.kind === "tool_use" && m.tool === "computer_use"),
    [liveStream.toolPreparing, messages],
  );
  React.useEffect(() => {
    computerUseDismissedRef.current = false;
  }, [conv.id]);
  React.useEffect(() => {
    if (running && hasComputerUseActivity && !computerUseOpen && !computerUseDismissedRef.current) {
      setComputerUseOpen(true);
    }
  }, [running, hasComputerUseActivity, computerUseOpen]);

  // Reset live preview cleanly whenever switching conversations or when a run stops.
  React.useEffect(() => {
    setLiveStream({ thinking: "", text: "", toolPreparing: "" });
    setLiveThinkingOpen(true);
  }, [conv.id]);

  React.useEffect(() => {
    if (!running) {
      setLiveStream({ thinking: "", text: "", toolPreparing: "" });
      return;
    }
    if (typeof EventSource === "undefined") return;
    let alive = true;
    const es = new EventSource(api.conversationStreamUrl(conv.id));

    const pullPersistedThenClear = (kind: string) => {
      void api
        .conversationMessages(conv.id, cursorRef.current)
        .then((r) => {
          if (!alive) return;
          if (r.items.length) {
            setMessages((prev) => mergeActivities(prev, r.items));
          }
          cursorRef.current = Math.max(cursorRef.current, r.cursor);
          setLiveStream((prev) => {
            if (kind === "thinking") return { ...prev, thinking: "" };
            if (kind === "text") return { ...prev, text: "" };
            if (kind === "tool_use") return { ...prev, toolPreparing: "" };
            if (kind === "result") return { thinking: "", text: "", toolPreparing: "" };
            return prev;
          });
          if (!r.running) {
            setRunning(false);
            onTitleMaybeChanged();
          }
        })
        .catch(() => {
          if (!alive) return;
          setLiveStream((prev) => {
            if (kind === "thinking") return { ...prev, thinking: "" };
            if (kind === "text") return { ...prev, text: "" };
            if (kind === "tool_use") return { ...prev, toolPreparing: "" };
            if (kind === "result") return { thinking: "", text: "", toolPreparing: "" };
            return prev;
          });
        });
    };

    const onSnapshot = (ev: MessageEvent) => {
      if (!alive) return;
      try {
        const snap = JSON.parse(ev.data) as {
          active?: boolean;
          thinking?: string;
          text?: string;
          tool_preparing?: string;
        };
        setLiveStream({
          thinking: snap.thinking ?? "",
          text: snap.text ?? "",
          toolPreparing: snap.tool_preparing ?? "",
        });
      } catch {
        /* ignore malformed frame */
      }
    };

    const onDelta = (ev: MessageEvent) => {
      if (!alive) return;
      try {
        const msg = JSON.parse(ev.data) as { kind?: string; delta?: string };
        switch (msg.kind) {
          case "thinking":
            if (msg.delta) {
              setLiveStream((prev) => ({ ...prev, thinking: prev.thinking + msg.delta }));
            }
            break;
          case "text":
            if (msg.delta) {
              setLiveStream((prev) => ({ ...prev, text: prev.text + msg.delta }));
            }
            break;
          case "tool_preparing":
            if (msg.delta) {
              setLiveStream((prev) => ({ ...prev, toolPreparing: msg.delta ?? "" }));
            }
            break;
          case "reset":
          case "clear":
            setLiveStream({ thinking: "", text: "", toolPreparing: "" });
            break;
          case "persisted":
            pullPersistedThenClear(msg.delta ?? "");
            break;
        }
      } catch {
        /* ignore malformed frame */
      }
    };

    es.addEventListener("snapshot", onSnapshot as EventListener);
    es.addEventListener("delta", onDelta as EventListener);

    return () => {
      alive = false;
      es.removeEventListener("snapshot", onSnapshot as EventListener);
      es.removeEventListener("delta", onDelta as EventListener);
      es.close();
    };
  }, [running, conv.id, onTitleMaybeChanged]);

  // poll while a turn is running: pull new steps after the cursor.
  React.useEffect(() => {
    if (!running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keepPolling = true;
      try {
        const r = await api.conversationMessages(conv.id, cursorRef.current);
        if (!live) return;
        if (r.items.length) {
          setMessages((prev) => mergeActivities(prev, r.items));
        }
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        keepPolling = r.running;
        setRunning(r.running);
        if (!r.running) onTitleMaybeChanged(); // first-turn auto-title landed
      } catch {
        /* transient — keep polling */
      } finally {
        // Slow responses must not overlap another poll with the same cursor.
        // Poll faster (250ms) when waiting for a cancelled turn to unwind for "Send now".
        if (live && keepPolling) timer = setTimeout(() => void tick(), interruptingRef.current ? 250 : 1000);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, interrupting, conv.id, onTitleMaybeChanged]);

  const loadFocusPage = React.useCallback((before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE), [conv.id]);
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    setMessages((prev) => mergeActivities(page.items, prev));
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
    setHasMore(page.hasMore);
  }, []);
  const focusHistory = useApprovalHistory(approvalFocus.state?.source, historyLoaded, messages, loadFocusPage, mergeFocusPage);

  // ---- transcript auto-scroll (open → bottom; stick to bottom unless scrolled up) ----
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const atBottomRef = React.useRef(true);
  const viewport = React.useCallback(
    () => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null,
    [],
  );
  // Scroll-up loads one older page and prepends it, preserving the visual position
  // so the view doesn't jump (record height/offset before, restore the delta after).
  const loadEarlier = React.useCallback(async () => {
    if (loadingMoreRef.current || !hasMoreRef.current) return;
    const vp = viewport();
    if (!vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight;
    const prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) {
        setMessages((prev) => mergeActivities(r.items, prev));
        earliestRef.current = r.items[0].seq;
      }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => {
        const v = viewport();
        if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
      });
    } catch {
      /* transient — a later scroll retries */
    } finally {
      loadingMoreRef.current = false;
    }
  }, [conv.id, viewport]);
  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      if (approvalFocus.state && !focusHistory.ready) return;
      const distFromBottom = vp.scrollHeight - (vp.scrollTop + vp.clientHeight);
      atBottomRef.current = distFromBottom <= 60;
      setShowScrollToBottom(distFromBottom > 180);
      if (vp.scrollTop <= 80) void loadEarlier(); // near top → pull an older page
      // Track which turn is currently near the top of the viewport for the timeline rail.
      const anchors = contentRef.current?.querySelectorAll<HTMLElement>("[data-turn-anchor]");
      if (anchors && anchors.length > 0) {
        const vpTop = vp.getBoundingClientRect().top + 96;
        let currentSeq: number | null = null;
        for (const el of anchors) {
          const seq = Number(el.dataset.turnAnchor);
          if (!Number.isFinite(seq)) continue;
          if (el.getBoundingClientRect().top <= vpTop) currentSeq = seq;
          else if (currentSeq === null) {
            currentSeq = seq;
            break;
          }
        }
        if (currentSeq !== null) setActiveTimelineSeq(currentSeq);
      }
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier, approvalFocus.state, focusHistory.ready]);
  // open/switch a conversation → jump to the latest (bottom)
  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) {
      vp.scrollTop = vp.scrollHeight;
      atBottomRef.current = true;
    }
  }, [conv.id, viewport]);
  // new activity or live streamed delta → stick to bottom only if the user is already pinned there
  // biome-ignore lint/correctness/useExhaustiveDependencies: message, running, and liveStream changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    if (approvalFocus.state || !atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [messages, running, liveStream.thinking.length, liveStream.text.length, liveStream.toolPreparing, viewport, approvalFocus.state]);

  const activeProfile = React.useMemo(
    () => profiles.find((p) => Number(p.id) === currentProfileId) ?? profiles.find((p) => p.is_default),
    [profiles, currentProfileId],
  );

  // Per-conversation token total, live — same accounting as the main-agent
  // console: completed runs' `result` sum + the in-progress run's latest `usage`.
  // Note: ARTEX emits CUMULATIVE usage across all model calls within one run
  // (resetting after each `result`), so the actual single-call context size is
  // the per-turn DELTA between consecutive `usage` entries. Also, OpenAI-format
  // providers (OpenAI / LiteLLM / NIM / llama-server / Ollama) already include
  // `cache_read_tokens` inside `input_tokens`, whereas Anthropic reports them
  // separately — avoid double-counting cached tokens on non-Anthropic profiles.
  const tokenTotal = React.useMemo(() => {
    const isAnthropic = activeProfile?.format === "anthropic";
    let i = 0,
      o = 0,
      cr = 0;
    let li = 0,
      lo = 0,
      lcr = 0,
      lcw = 0;
    let runHadUsage = false;
    let latestContextTokens = 0;
    let turns = 0; // agent loop turns = model call count (one kind='usage' entry each)

    const turnContextFromDelta = (dIn: number, dCacheRead: number, dCacheWrite: number) => {
      if (isAnthropic) return dIn + dCacheRead + dCacheWrite;
      return Math.max(dIn, dCacheRead);
    };

    for (const a of messages) {
      if (a.kind === "result") {
        const ri = a.input_tokens ?? 0;
        const ro = a.output_tokens ?? 0;
        const rcr = a.cache_read_tokens ?? 0;
        const rcw = a.cache_write_tokens ?? 0;
        i += ri;
        o += ro;
        cr += rcr;
        // Only fall back to `result` tokens when this run had no per-call `usage`
        // entries (otherwise `result` is the multi-turn cumulative sum, and we
        // already captured the exact last single-call context from `usage`).
        if (!runHadUsage) {
          const ctx = turnContextFromDelta(ri, rcr, rcw);
          if (ctx > 0) latestContextTokens = ctx;
        }
        li = lo = lcr = lcw = 0;
        runHadUsage = false;
      } else if (a.kind === "usage") {
        turns += 1;
        const ci = a.input_tokens ?? 0;
        const co = a.output_tokens ?? 0;
        const ccr = a.cache_read_tokens ?? 0;
        const ccw = a.cache_write_tokens ?? 0;
        const dIn = ci >= li ? ci - li : ci;
        const dCacheRead = ccr >= lcr ? ccr - lcr : ccr;
        const dCacheWrite = ccw >= lcw ? ccw - lcw : ccw;
        const ctx = turnContextFromDelta(dIn, dCacheRead, dCacheWrite);
        if (ctx > 0) latestContextTokens = ctx;
        li = ci;
        lo = co;
        lcr = ccr;
        lcw = ccw;
        runHadUsage = true;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0, latestContextTokens };
  }, [messages, activeProfile?.format]);

  // Prompt history for ArrowUp/ArrowDown recall in Composer.
  const promptHistory = React.useMemo(
    () =>
      turns
        .map((t) => (t.summary || "").trim())
        .filter((s) => s.length > 0),
    [turns],
  );

  const visibleTurnSeqs = React.useMemo(
    () => messages.filter((m) => m.kind === "user").map((m) => m.seq),
    [messages],
  );

  const scrollToBottomSmooth = React.useCallback(() => {
    const vp = viewport();
    if (!vp) return;
    atBottomRef.current = true;
    setShowScrollToBottom(false);
    vp.scrollTo({ top: vp.scrollHeight, behavior: "smooth" });
  }, [viewport]);

  // Jump to any activity seq in the conversation — automatically fetches older
  // history pages if the target message lives above the currently loaded window.
  const jumpToSeq = React.useCallback(
    async (targetSeq: number) => {
      const flashAndScroll = () => {
        const el = contentRef.current?.querySelector<HTMLElement>(`[data-activity-seq="${targetSeq}"], [data-turn-anchor="${targetSeq}"]`);
        if (!el) return false;
        atBottomRef.current = false;
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        setLocatedSeq(targetSeq);
        clearTimeout(locateTimerRef.current);
        locateTimerRef.current = setTimeout(() => setLocatedSeq(null), 1800);
        return true;
      };
      if (flashAndScroll()) return;
      // Load older pages until targetSeq is in view or top of history is reached.
      let guard = 0;
      while (hasMoreRef.current && earliestRef.current > targetSeq && guard < 15) {
        guard += 1;
        try {
          const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
          if (!r.items.length) break;
          setMessages((prev) => mergeActivities(r.items, prev));
          earliestRef.current = r.items[0].seq;
          hasMoreRef.current = r.hasMore;
          setHasMore(r.hasMore);
        } catch {
          break;
        }
      }
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          flashAndScroll();
        });
      });
    },
    [conv.id],
  );

  const dispatchConversationMessage = React.useCallback(
    async (msg: string, atts: ChatAttachment[], max409Retries = 0): Promise<boolean> => {
      setSending(true);
      try {
        for (let attempt = 0; attempt <= max409Retries; attempt++) {
          try {
            await api.sendConversationMessage(conv.id, msg, atts.length ? atts : undefined);
            // The live loop pulls the persisted human turn immediately. Sharing that
            // fetch avoids racing a separate post-send request against the poller.
            setRunning(true);
            return true;
          } catch (e) {
            const errMsg = (e as Error).message || "";
            const is409 = errMsg.includes("409") || errMsg.toLowerCase().includes("still processing");
            if (is409 && attempt < max409Retries) {
              await new Promise((r) => setTimeout(r, 350));
              continue;
            }
            throw e;
          }
        }
        return false;
      } finally {
        setSending(false);
      }
    },
    [conv.id],
  );

  const handleFork = React.useCallback(
    async (upToSeq?: number) => {
      if (running) {
        toast.error("กรุณารอให้รอบปัจจุบันจบก่อนหรือกดหยุดก่อนทำการ Fork");
        return;
      }
      try {
        const forked = await api.forkConversation(conv.id, upToSeq);
        toast.success(
          upToSeq ? `Fork แชทถึงรอบนี้เรียบร้อย (#${forked.id})` : `Fork บทสนทนาทั้งหมดเรียบร้อย (#${forked.id})`,
        );
        onForkCreated(forked);
      } catch (e) {
        toast.error("Fork ไม่สำเร็จ: " + (e as Error).message);
      }
    },
    [conv.id, running, onForkCreated],
  );

  const handleEditTurn = React.useCallback(
    async (turnSeq: number, nextContent: string): Promise<boolean> => {
      if (running || sending) {
        toast.error("ไม่สามารถแก้ไขระหว่างที่ Agent กำลังทำงาน");
        return false;
      }
      try {
        await api.rewindConversation(conv.id, turnSeq);
        setHistoryReloadNonce((n) => n + 1);
        await dispatchConversationMessage(nextContent, [], 4);
        onConvUpdated();
        toast.success("ย้อนกลับและส่งข้อความที่แก้ไขใหม่แล้ว");
        return true;
      } catch (e) {
        toast.error("แก้ไขและส่งใหม่ไม่สำเร็จ: " + (e as Error).message);
        return false;
      }
    },
    [conv.id, running, sending, dispatchConversationMessage, onConvUpdated],
  );

  const handleRewindToTurn = React.useCallback(
    async (turnSeq: number) => {
      if (running || sending) {
        toast.error("ไม่สามารถย้อนกลับระหว่างที่ Agent กำลังทำงาน");
        return;
      }
      try {
        const res = await api.rewindConversation(conv.id, turnSeq);
        let restored = res.restored_body || "";
        if (restored.startsWith("{")) {
          try {
            const parsed = JSON.parse(restored);
            if (parsed && typeof parsed.text === "string") restored = parsed.text;
          } catch {
            /* plain text */
          }
        }
        if (restored) setInput(restored);
        setHistoryReloadNonce((n) => n + 1);
        onConvUpdated();
        toast.success(`ย้อนกลับลบ ${res.removed_turns} รอบสนทนา และนำข้อความกลับมาที่ช่องพิมพ์แล้ว`);
      } catch (e) {
        toast.error("ย้อนกลับไม่สำเร็จ: " + (e as Error).message);
      }
    },
    [conv.id, running, sending, onConvUpdated],
  );

  const handleRegenerateTurn = React.useCallback(
    async (turnSeq: number) => {
      if (running || sending) {
        toast.error("ไม่สามารถสร้างคำตอบใหม่ระหว่างที่ Agent กำลังทำงาน");
        return;
      }
      try {
        const res = await api.rewindConversation(conv.id, turnSeq);
        let promptText = res.restored_body || "";
        let restoredAtts: ChatAttachment[] = [];
        if (promptText.startsWith("{")) {
          try {
            const parsed = JSON.parse(promptText);
            if (parsed && typeof parsed.text === "string") {
              promptText = parsed.text;
              if (Array.isArray(parsed.attachments)) restoredAtts = parsed.attachments;
            }
          } catch {
            /* plain text */
          }
        }
        setHistoryReloadNonce((n) => n + 1);
        if (!promptText.trim() && restoredAtts.length === 0) {
          toast.error("ไม่พบข้อความต้นฉบับสำหรับสร้างคำตอบใหม่");
          return;
        }
        await dispatchConversationMessage(promptText, restoredAtts, 4);
        onConvUpdated();
        toast.success("กำลังสร้างคำตอบรอบนี้ใหม่…");
      } catch (e) {
        toast.error("สร้างคำตอบใหม่ไม่สำเร็จ: " + (e as Error).message);
      }
    },
    [conv.id, running, sending, dispatchConversationMessage, onConvUpdated],
  );

  const startDeleteMode = React.useCallback((initialTurnSeq?: number) => {
    setDeleteMode(true);
    setSelectedTurnSeqs(initialTurnSeq ? new Set([initialTurnSeq]) : new Set());
  }, []);

  const toggleTurnSelected = React.useCallback((turnSeq: number) => {
    setSelectedTurnSeqs((prev) => {
      const next = new Set(prev);
      if (next.has(turnSeq)) next.delete(turnSeq);
      else next.add(turnSeq);
      return next;
    });
  }, []);

  const handleConfirmDeleteTurns = React.useCallback(async () => {
    const seqs = [...selectedTurnSeqs];
    if (seqs.length === 0 || deletingTurns) return;
    setDeletingTurns(true);
    try {
      const res = await api.deleteConversationTurns(conv.id, seqs);
      setDeleteMode(false);
      setSelectedTurnSeqs(new Set());
      setHistoryReloadNonce((n) => n + 1);
      onConvUpdated();
      toast.success(`ลบ ${res.deleted_turns} รอบสนทนาออกจากแชทและบริบทโมเดลเรียบร้อย`);
    } catch (e) {
      toast.error("ลบข้อความไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setDeletingTurns(false);
    }
  }, [conv.id, selectedTurnSeqs, deletingTurns, onConvUpdated]);

  const transcriptChatActions = React.useMemo<TranscriptChatActions>(
    () => ({
      disabled: running || sending || deletingTurns,
      deleteMode,
      selectedTurnSeqs,
      onToggleTurnSelected: toggleTurnSelected,
      onStartDeleteMode: startDeleteMode,
      onEditTurn: handleEditTurn,
      onRewindToTurn: handleRewindToTurn,
      onRegenerateTurn: handleRegenerateTurn,
      onForkFromSeq: handleFork,
    }),
    [
      running,
      sending,
      deletingTurns,
      deleteMode,
      selectedTurnSeqs,
      toggleTurnSelected,
      startDeleteMode,
      handleEditTurn,
      handleRewindToTurn,
      handleRegenerateTurn,
      handleFork,
    ],
  );

  // pickFiles uploads into this conversation's session dir (sessions/conv-<id>/
  // uploads/) and queues the returned metadata to send with the next message.
  async function pickFiles(files: File[]) {
    if (files.length === 0) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error("Upload failed: " + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  async function pickFolder(folderName: string, files: File[]) {
    if (files.length === 0 || uploading) return;
    setUploading(true);
    try {
      const r = await api.chatUploadFolder("session", `conv-${conv.id}`, folderName, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
      toast.success(`อัปโหลดโฟลเดอร์ "${folderName}" เข้า Shared /workspace แล้ว`);
    } catch (e) {
      toast.error("Folder upload failed: " + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  async function attachWorkspace(wsPath: string) {
    if (!wsPath || uploading) return;
    setUploading(true);
    try {
      const r = await api.attachChatWorkspace(wsPath, conv.id);
      setAttachments((prev) => (prev.some((x) => x.path === r.attachment.path) ? prev : [...prev, r.attachment]));
      toast.success(`แนบโฟลเดอร์ ${wsPath} จาก Shared /workspace แล้ว`);
    } catch (e) {
      toast.error("Attach workspace failed: " + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  // Auto-drain the head of the queue whenever the agent becomes idle.
  // NOTE: Do NOT gate post-await cleanup on an effect-local `cancelled` flag, because
  // `dispatchConversationMessage` flips `sending` -> true and re-runs this effect's
  // cleanup while the POST is still in flight; instead guard with `activeConvIdRef`
  // + `dispatchedIdsRef` so each queued message is guaranteed at-most-once delivery.
  React.useEffect(() => {
    if (running || sending || !historyLoaded || queuePaused || queuedMessages.length === 0) return;
    if (drainingRef.current) return;
    const head = queuedMessages[0];
    if (dispatchedIdsRef.current.has(head.id)) {
      setQueuedMessages((prev) => prev.filter((item) => item.id !== head.id));
      return;
    }
    const targetConvId = conv.id;
    drainingRef.current = true;
    dispatchedIdsRef.current.add(head.id);
    // Remove from the visible queue immediately as soon as dispatch begins, and
    // restore + pause only if the HTTP send truly fails.
    setQueuedMessages((prev) => prev.filter((item) => item.id !== head.id));
    void (async () => {
      try {
        await dispatchConversationMessage(head.text, head.attachments, 10);
        if (activeConvIdRef.current === targetConvId) {
          setInterrupting(false);
        }
      } catch (e) {
        dispatchedIdsRef.current.delete(head.id);
        if (activeConvIdRef.current === targetConvId) {
          setInterrupting(false);
          setQueuePaused(true);
          setQueuedMessages((prev) => (prev.some((x) => x.id === head.id) ? prev : [{ ...head, urgent: false }, ...prev]));
          toast.error("Queued send failed: " + (e as Error).message);
        }
      } finally {
        drainingRef.current = false;
      }
    })();
  }, [running, sending, historyLoaded, queuePaused, queuedMessages, conv.id, dispatchConversationMessage]);

  async function send() {
    const msg = input.trim();
    const atts = attachments;
    if (side.handleCommand(msg, () => setInput(""))) return;
    if (msg === "/fork" && atts.length === 0) {
      setInput("");
      await handleFork();
      return;
    }
    if (!msg && atts.length === 0) return;
    if (running || sending) {
      const id = nextQueueIdRef.current++;
      setQueuedMessages((prev) => [...prev, { id, text: msg, attachments: atts, createdAt: Date.now() }]);
      setQueuePaused(false);
      setInput("");
      setAttachments([]);
      return;
    }
    setInput("");
    setAttachments([]);
    try {
      await dispatchConversationMessage(msg, atts, 0);
    } catch (e) {
      toast.error("Send failed: " + (e as Error).message);
      setInput(msg); // restore so the user doesn't lose their text
      setAttachments(atts); // and their attachments
    }
  }

  async function sendImmediate() {
    const msg = input.trim();
    const atts = attachments;
    if (side.handleCommand(msg, () => setInput(""))) return;
    if (!msg && atts.length === 0) return;
    if (!running && !sending) {
      await send();
      return;
    }
    const id = nextQueueIdRef.current++;
    const urgentItem: QueuedChatMessage = { id, text: msg, attachments: atts, createdAt: Date.now(), urgent: true };
    setQueuedMessages((prev) => [urgentItem, ...prev.map((x) => ({ ...x, urgent: false }))]);
    setQueuePaused(false);
    setInterrupting(true);
    setInput("");
    setAttachments([]);
    try {
      await api.stopConversation(conv.id);
    } catch (e) {
      // If the turn already finished just before stop landed, the auto-drain effect will send it.
      const m = (e as Error).message || "";
      if (!m.includes("404") && !m.toLowerCase().includes("not running")) {
        toast.error("Stop before immediate send failed: " + m);
      }
    }
  }

  async function sendQueuedNow(id: number) {
    setQueuedMessages((prev) => {
      const target = prev.find((x) => x.id === id);
      if (!target) return prev;
      const rest = prev.filter((x) => x.id !== id).map((x) => ({ ...x, urgent: false }));
      return [{ ...target, urgent: true }, ...rest];
    });
    setQueuePaused(false);
    if (running) {
      setInterrupting(true);
      try {
        await api.stopConversation(conv.id);
      } catch (e) {
        const m = (e as Error).message || "";
        if (!m.includes("404") && !m.toLowerCase().includes("not running")) {
          toast.error("Stop failed: " + m);
        }
      }
    }
  }

  function editQueued(id: number) {
    const target = queuedMessages.find((x) => x.id === id);
    if (!target) return;
    setQueuedMessages((prev) => prev.filter((x) => x.id !== id));
    setInput((prev) => (prev.trim() ? `${target.text}\n${prev}` : target.text));
    if (target.attachments.length > 0) {
      setAttachments((prev) => {
        const seen = new Set(prev.map((a) => a.path));
        return [...prev, ...target.attachments.filter((a) => !seen.has(a.path))];
      });
    }
  }

  function removeQueued(id: number) {
    setQueuedMessages((prev) => prev.filter((x) => x.id !== id));
  }

  function clearQueue() {
    setQueuedMessages([]);
    setInterrupting(false);
    setQueuePaused(false);
  }

  // stop aborts the in-flight run for this conversation. If messages are queued,
  // pause auto-drain so manual Stop doesn't immediately fire the next queued prompt.
  async function stop() {
    if (stopping) return;
    setStopping(true);
    setInterrupting(false);
    if (queuedMessages.length > 0) {
      setQueuePaused(true);
    }
    try {
      await api.stopConversation(conv.id);
    } catch (e) {
      toast.error("Stop failed: " + (e as Error).message);
    } finally {
      setStopping(false);
    }
  }

  return (
    <SideQuestionWorkspace side={side} label={agent?.name ?? conv.agent_key} composerLayout="inline">
      {/* header: which agent + live + token meta */}
      <div className="flex min-w-0 shrink-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        <Bot className="text-muted-foreground size-4 shrink-0" />
        <span className="min-w-0 max-w-48 truncate text-sm font-medium">{agent?.name ?? conv.agent_key}</span>
        <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{conv.agent_key}</span>
        {agent && !agent.builtin && (
          <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px]">
            Custom
          </Badge>
        )}
        {agent?.description && (
          <span className="text-muted-foreground min-w-0 truncate text-xs">{agent.description}</span>
        )}
        {running && <LiveBadge />}
        {conv.forked_from_conversation_id ? (
          <button
            type="button"
            onClick={() => onSelectConversation(conv.forked_from_conversation_id!)}
            title={`เปิดแชทต้นทาง #${conv.forked_from_conversation_id}`}
            className="inline-flex shrink-0 items-center gap-1 rounded-full border border-border/80 bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <GitForkIcon className="size-3" />
            <span>Forked from #{conv.forked_from_conversation_id}</span>
          </button>
        ) : null}
        <SideQuestionButton side={side} />
        <Button
          type="button"
          size="sm"
          variant={computerUseOpen ? "secondary" : "outline"}
          className="h-7 shrink-0 gap-1.5 px-2.5 text-xs"
          onClick={() => {
            setComputerUseOpen((v) => {
              const next = !v;
              if (!next) computerUseDismissedRef.current = true;
              return next;
            });
          }}
          title="เปิด/ปิดจอ Computer Use แบบสดข้างห้องแชท (เบราว์เซอร์ Sandbox + Host Mac)"
        >
          <MonitorIcon className="size-3.5" />
          <span>Computer Use</span>
          {hasComputerUseActivity && (
            <span className="size-1.5 rounded-full bg-emerald-500" />
          )}
        </Button>
        <div className="ml-auto flex min-w-0 max-w-full items-center justify-end gap-2 text-xs max-sm:w-full max-sm:flex-wrap">
          {tokenTotal.turns > 0 && (
            <span title="Agent loop turns (model calls)" className="hidden text-muted-foreground tabular-nums lg:inline">
              {tokenTotal.turns} turns
            </span>
          )}
          <ChatHeaderControls
            conv={conv}
            activeProfile={activeProfile}
            tokenTotal={tokenTotal}
            running={running}
            compactMode={compactMode}
            onToggleCompactMode={() => setCompactMode((v) => !v)}
            onExpandAll={() => setExpandSignal((s) => ({ mode: "expanded", rev: (s?.rev ?? 0) + 1 }))}
            onCollapseAll={() => setExpandSignal((s) => ({ mode: "collapsed", rev: (s?.rev ?? 0) + 1 }))}
            onOpenSearch={() => setSearchOpen(true)}
            onForkFull={() => handleFork()}
            onStartDeleteMode={() => startDeleteMode()}
            hasTurns={turns.length > 0 || visibleTurnSeqs.length > 0}
          />
        </div>
      </div>

      <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          <PipelineMissionStrip convId={conv.id} running={running} messageCount={messages.length} />

          <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />

          {/* messages + right-edge turn timeline rail + floating scroll-to-bottom */}
          <div className="relative flex min-h-0 min-w-0 flex-1 overflow-hidden">
            <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
              <div className="min-w-0 max-w-full px-4 py-3" ref={contentRef}>
                {messages.length === 0 && !running ? (
                  <div className="text-muted-foreground py-10 text-center text-sm">
                    Start a conversation with "{agent?.name ?? conv.agent_key}"
                  </div>
                ) : (
                  <>
                    {hasMore && (
                      <div className="text-muted-foreground/70 pb-2 text-center text-[11px]">Scroll up to load earlier messages…</div>
                    )}
                    <Transcript
                      activity={messages}
                      live={running}
                      chat
                      fetchDetail={fetchDetail}
                      focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined}
                      locatedSeq={locatedSeq}
                      chatActions={transcriptChatActions}
                      viewPrefs={{ compactMode, expandSignal }}
                    />
                    {running && (liveStream.thinking || liveStream.text || liveStream.toolPreparing) && (
                      <div className="mt-3 space-y-2.5 animate-in fade-in duration-150">
                        {liveStream.thinking && (
                          <div className="rounded-lg border border-border/70 bg-muted/30 px-3 py-2 text-xs">
                            <button
                              type="button"
                              onClick={() => setLiveThinkingOpen((v) => !v)}
                              className="flex w-full items-center gap-1.5 text-left font-medium text-muted-foreground hover:text-foreground"
                            >
                              {liveThinkingOpen ? (
                                <ChevronDownIcon className="size-3.5 shrink-0" />
                              ) : (
                                <ChevronRightIcon className="size-3.5 shrink-0" />
                              )}
                              <span className="size-1.5 shrink-0 animate-pulse rounded-full bg-violet-500" />
                              <span>Reasoning</span>
                              <span className="ml-auto font-mono text-[10px] text-muted-foreground/70 tabular-nums">
                                {liveStream.thinking.length.toLocaleString()} chars
                              </span>
                            </button>
                            {liveThinkingOpen && (
                              <div className="mt-2 max-h-64 overflow-y-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-muted-foreground/90">
                                {liveStream.thinking}
                                {!liveStream.text && !liveStream.toolPreparing && (
                                  <span className="ml-0.5 inline-block h-3.5 w-1.5 animate-pulse align-middle bg-violet-500/80" />
                                )}
                              </div>
                            )}
                          </div>
                        )}
                        {liveStream.toolPreparing && (
                          <div className="inline-flex items-center gap-1.5 rounded-md border border-border/70 bg-muted/40 px-2.5 py-1 text-xs text-muted-foreground">
                            <Loader2Icon className="size-3 animate-spin" />
                            <span>
                              {liveStream.toolPreparing === "__compacting__" ? (
                                "Compacting conversation context…"
                              ) : (
                                <>
                                  Preparing tool <code className="font-mono text-foreground">{liveStream.toolPreparing}</code>…
                                </>
                              )}
                            </span>
                          </div>
                        )}
                        {liveStream.text && (
                          <div className="rounded-xl border border-border/60 bg-card/60 px-4 py-3 text-sm">
                            <Markdown text={liveStream.text} />
                            <span className="ml-0.5 inline-block h-4 w-1.5 animate-pulse align-middle bg-foreground/70" />
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}
              </div>
            </ScrollArea>

            <TurnTimelineRail turns={turns} activeSeq={activeTimelineSeq} onSelectSeq={(seq) => void jumpToSeq(seq)} />

            {showScrollToBottom && (
              <Button
                type="button"
                size="icon-sm"
                variant="secondary"
                onClick={scrollToBottomSmooth}
                title="เลื่อนลงข้อความล่าสุด"
                aria-label="เลื่อนลงข้อความล่าสุด"
                className="absolute right-8 bottom-3 z-20 size-8 rounded-full border shadow-md transition-all hover:scale-105"
              >
                <ArrowDownIcon className="size-4" />
              </Button>
            )}
          </div>

          <MessageDeletionToolbar
            active={deleteMode}
            selectedCount={selectedTurnSeqs.size}
            totalTurns={visibleTurnSeqs.length}
            busy={deletingTurns}
            onSelectAll={() => setSelectedTurnSeqs(new Set(visibleTurnSeqs))}
            onClearSelection={() => setSelectedTurnSeqs(new Set())}
            onCancel={() => {
              setDeleteMode(false);
              setSelectedTurnSeqs(new Set());
            }}
            onConfirmDelete={handleConfirmDeleteTurns}
          />

          <ConversationSearchDialog
            convId={conv.id}
            open={searchOpen}
            onOpenChange={setSearchOpen}
            onSelectSeq={(seq) => void jumpToSeq(seq)}
          />

          <Composer
            value={input}
            onChange={setInput}
            onSend={send}
            onSendImmediate={sendImmediate}
            disabled={running || sending || deleteMode}
            allowBtw
            promptHistory={promptHistory}
            placeholder={
              deleteMode
                ? "กำลังอยู่ในโหมดเลือกข้อความเพื่อลบ — กดยืนยันหรือยกเลิกด้านบน…"
                : running
                  ? "Agent กำลังทำงาน — พิมพ์เพื่อเข้าคิว (Enter), ส่งทันที (Alt+Enter), หรือ /btw ถามแทรก…"
                  : "พิมพ์คำสั่ง, @ อ้างอิงข้อมูล, /fork แยกแชท, ↑↓ ย้อนดูคำสั่งเดิม (Enter เพื่อส่ง)"
            }
            running={running}
            onStop={stop}
            stopDisabled={stopping}
            attachments={attachments}
            onPickFiles={pickFiles}
            onPickFolder={pickFolder}
            onAttachWorkspace={attachWorkspace}
            onRemoveAttachment={(path) => setAttachments((p) => p.filter((x) => x.path !== path))}
            uploading={uploading}
            queuedMessages={queuedMessages}
            onSendQueuedNow={sendQueuedNow}
            onEditQueued={editQueued}
            onRemoveQueued={removeQueued}
            onClearQueue={clearQueue}
            interrupting={interrupting}
            queuePaused={queuePaused}
            onResumeQueue={() => setQueuePaused(false)}
            computerUsePanelOpen={computerUseOpen}
            onToggleComputerUsePanel={() => {
              setComputerUseOpen((v) => {
                const next = !v;
                if (!next) computerUseDismissedRef.current = true;
                return next;
              });
            }}
          />
          <LLMProfileRow
            profiles={profiles}
            selected={currentProfileId}
            onChange={changeProfile}
            disabled={running || sending}
            rightSlot={<TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />}
          />
        </div>
        {computerUseOpen && (
          <ComputerUsePanel
            sessionKey={`conv-${conv.id}`}
            agentRunning={running}
            onClose={() => {
              computerUseDismissedRef.current = true;
              setComputerUseOpen(false);
            }}
          />
        )}
      </div>
    </SideQuestionWorkspace>
  );
}

// ConversationItem is one row in the left rail: title, agent subtitle, inline
// rename, pin marker, and a compact action menu. Rows nested under an agent
// group drop the agent subtitle (showAgent=false) — the header already says it.
const ConversationItem = React.memo(function ConversationItem({
  conv,
  agent,
  showAgent = true,
  active,
  renaming,
  renameText,
  onSelect,
  onStartRename,
  onRenameText,
  onCommitRename,
  onCancelRename,
  onTogglePinned,
  onFork,
  onDelete,
  selectionMode,
  selectedForDelete,
  onSelectedForDeleteChange,
}: {
  conv: Conversation;
  agent?: Agent;
  showAgent?: boolean;
  active: boolean;
  renaming: boolean;
  renameText: string;
  onSelect: (id: number) => void;
  onStartRename: (conversation: Conversation) => void;
  onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void;
  onCancelRename: () => void;
  onTogglePinned: (conversation: Conversation) => void;
  onFork: (conversation: Conversation) => void;
  onDelete: (id: number) => void;
  selectionMode: boolean;
  selectedForDelete: boolean;
  onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div
      className={cn(
        "group flex min-w-0 items-center gap-1 rounded-md pr-1 transition-colors",
        active ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
      )}
    >
      {selectionMode && (
        <Checkbox
          checked={selectedForDelete}
          onCheckedChange={(checked) => onSelectedForDeleteChange(conv.id, checked === true)}
          aria-label={`Select conversation "${conv.title || "New conversation"}"`}
          className="ml-1 shrink-0"
        />
      )}
      {renaming ? (
        <input
          ref={renameInputRef}
          value={renameText}
          onChange={(e) => onRenameText(e.target.value)}
          onBlur={() => {
            if (!cancelRenameRef.current) onCommitRename(conv.id, renameText);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") onCommitRename(conv.id, renameText);
            if (e.key === "Escape") {
              e.preventDefault();
              cancelRenameRef.current = true;
              onCancelRename();
            }
          }}
          className="border-input bg-background min-w-0 flex-1 rounded-md border px-2 py-1 text-sm"
        />
      ) : (
        <button
          type="button"
          onClick={() => onSelect(conv.id)}
          onDoubleClick={() => onStartRename(conv)}
          title="Double-click to rename"
          className="min-w-0 flex-1 rounded-md px-2 py-1.5 text-left"
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {pinned && <PinIcon className="text-primary size-3 shrink-0" aria-label="Pinned" />}
            {conv.forked_from_conversation_id ? (
              <span title={`Forked from #${conv.forked_from_conversation_id}`} className="inline-flex shrink-0">
                <GitForkIcon className="text-muted-foreground size-3" aria-label="Forked" />
              </span>
            ) : null}
            <div className="truncate text-sm">{conv.title || "New conversation"}</div>
            {conv.running ? (
              <Badge variant="secondary" className="shrink-0 gap-1" title="Agent is running">
                <Spinner className="size-3" aria-hidden="true" />
                Running
              </Badge>
            ) : null}
          </div>
          <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            {showAgent && (
              <>
                <Bot className="size-3 shrink-0" />
                <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
                <span className="shrink-0">·</span>
              </>
            )}
            <span className="shrink-0">
              {new Date(conv.created_at).toLocaleDateString("zh-CN", {
                month: "numeric",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              })}
            </span>
            <span className="shrink-0 opacity-60">#{conv.id}</span>
          </div>
        </button>
      )}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground shrink-0"
            aria-label={`Manage conversation "${conv.title || "New conversation"}"`}
          >
            <MoreHorizontalIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem onSelect={() => onStartRename(conv)}>
              <PencilIcon />
              Rename
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>
              {pinned ? <PinOffIcon /> : <PinIcon />}
              {pinned ? "Unpin" : "Pin"}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={Boolean(conv.running)} onSelect={() => onFork(conv)}>
              <GitForkIcon />
              Fork
            </DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}>
              <Trash2Icon />
              Delete
            </DropdownMenuItem>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete conversation "{conv.title || "New conversation"}"?</AlertDialogTitle>
            <AlertDialogDescription>This action cannot be undone.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => onDelete(conv.id)}>Delete</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
});

// AgentGroupHeader is the sticky, clickable divider above one agent's rows:
// collapse chevron, agent name, a running marker, and the row count.
function AgentGroupHeader({
  group,
  collapsed,
  hasActive,
  onToggle,
}: {
  group: AgentGroup;
  collapsed: boolean;
  hasActive: boolean;
  onToggle: (key: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onToggle(group.key)}
      aria-expanded={!collapsed}
      title={collapsed ? `Expand "${group.name}"` : `Collapse "${group.name}"`}
      className={cn(
        "sticky top-0 z-10 flex min-w-0 items-center gap-1.5 rounded-md bg-card px-1.5 py-1 text-left font-medium text-[11px] transition-colors hover:bg-accent/50",
        collapsed && hasActive ? "text-foreground" : "text-muted-foreground",
      )}
    >
      <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", !collapsed && "rotate-90")} />
      <Bot className="size-3 shrink-0" />
      <span className="min-w-0 flex-1 truncate">{group.name}</span>
      {collapsed && hasActive && (
        <span className="size-1.5 shrink-0 rounded-full bg-primary" title="The current conversation is in this group" />
      )}
      {group.runningCount > 0 && (
        <Spinner className="size-3 shrink-0" aria-label={`${group.runningCount} conversations running`} />
      )}
      <span className="shrink-0 tabular-nums opacity-60">{group.conversations.length}</span>
    </button>
  );
}

export default function ChatPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [agentFilter, setAgentFilter] = React.useState<string | null>(null);
  const [sidebarQuery, setSidebarQuery] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [sourceRequested, setSourceRequested] = React.useState(false);
  const [convsLoaded, setConvsLoaded] = React.useState(false);
  const selectConversation = React.useCallback((id: number | null) => {
    if (id !== selectedId) {
      const url = new URL(window.location.href);
      url.searchParams.delete("approval");
      setSourceRequested(false);
      window.history.replaceState(null, "", url);
    }
    setSelectedId(id);
  }, [selectedId]);

  const [renamingId, setRenamingId] = React.useState<number | null>(null);
  const [renameText, setRenameText] = React.useState("");
  const [selectedConversationIds, setSelectedConversationIds] = React.useState<Set<number>>(() => new Set());
  // selectionMode gates the multi-select UI: off by default (clean list, no
  // checkboxes); the header "Select" button turns it on, "Done" turns it off and
  // clears the selection.
  const [selectionMode, setSelectionMode] = React.useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);
  const [visibleConversationCount, setVisibleConversationCount] = React.useState(CONVERSATION_LIST_PAGE);
  // Collapsed agent groups. Hydrated from localStorage after mount (not a lazy
  // useState init) so the server and client render the same first pass.
  const [collapsedAgents, setCollapsedAgents] = React.useState<Set<string>>(() => new Set());
  // Pending text + uploaded attachments handed off from a draft that created a
  // conversation via the paperclip, keyed by the new conversation id (consumed once
  // by ChatView on mount; ids never repeat, so leftover entries are harmless).
  const [pendingByConv, setPendingByConv] = React.useState<
    Record<number, { input?: string; attachments?: ChatAttachment[] }>
  >({});

  const conversationListSeq = React.useRef(0);
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const items = await api.conversations();
      if (seq === conversationListSeq.current) { setConvs(items); setConvsLoaded(true); }
    } catch {
      // Preserve the selected transcript and list on a transient poll failure.
    }
  }, []);
  React.useEffect(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* Agent metadata is optional for rendering an existing conversation. */
      });
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {
        /* The conversation remains usable without profile labels. */
      });
  }, []);

  // One list poll supplies runtime state for all sidebar rows, including the
  // unselected ones. Await completion so slow requests do not overlap.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await reloadConvs();
      if (!disposed) timer = setTimeout(() => void poll(), 2000);
    }
    void poll();
    return () => {
      disposed = true;
      conversationListSeq.current++;
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    setSelectedConversationIds((current) => {
      if (current.size === 0) return current;
      const live = new Set(convs.map((conversation) => conversation.id));
      const next = new Set([...current].filter((id) => live.has(id)));
      return next.size === current.size ? current : next;
    });
  }, [convs]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(COLLAPSED_AGENTS_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys))
        setCollapsedAgents(new Set(keys.filter((key): key is string => typeof key === "string")));
    } catch {
      // Corrupted entry → start with everything expanded.
    }
  }, []);

  const toggleAgentCollapsed = React.useCallback((key: string) => {
    setCollapsedAgents((current) => {
      const next = new Set(current);
      if (!next.delete(key)) next.add(key);
      setLocalStorageValue(COLLAPSED_AGENTS_KEY, JSON.stringify([...next]));
      return next;
    });
  }, []);

  // Restore the open conversation from the URL (?c=<id>) on mount, so a refresh
  // returns to the same thread instead of the empty draft view. Runs after
  // hydration (not a lazy useState init) to avoid a server/client mismatch.
  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setSourceRequested(params.has("approval"));
    const c = params.get("c");
    const id = c ? Number(c) : NaN;
    if (Number.isFinite(id)) setSelectedId(id);
  }, []);
  // Mirror the current selection into the URL (replaceState → no history spam). A
  // selectedId with no matching conversation (e.g. a stale ?c=, or a just-created
  // one before reloadConvs lands) simply renders the draft view — harmless — so we
  // deliberately do NOT auto-clear it here (that raced new-conversation creation).
  React.useEffect(() => {
    const url = new URL(window.location.href);
    if (selectedId != null) url.searchParams.set("c", String(selectedId));
    else url.searchParams.delete("c");
    window.history.replaceState(null, "", url);
  }, [selectedId]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const agentByKey = React.useMemo(() => new Map(agents.map((agent) => [agent.key, agent])), [agents]);
  const filteredConversations = React.useMemo(() => {
    const q = sidebarQuery.trim().toLowerCase();
    return convs.filter((conversation) => {
      if (agentFilter !== null && conversation.agent_key !== agentFilter) return false;
      if (!q) return true;
      const title = (conversation.title || "New conversation").toLowerCase();
      return title.includes(q) || `#${conversation.id}`.includes(q) || String(conversation.id) === q;
    });
  }, [convs, agentFilter, sidebarQuery]);
  const visibleConversations = React.useMemo(
    () => filteredConversations.slice(0, visibleConversationCount),
    [filteredConversations, visibleConversationCount],
  );
  // Pinned rows stay a flat block above the groups (server order = pinned_at DESC);
  // everything else is bucketed per agent, most-recently-active agent first.
  const pinnedConversations = React.useMemo(
    () => visibleConversations.filter(conversationIsPinned),
    [visibleConversations],
  );
  const agentGroups = React.useMemo(
    () =>
      groupByAgent(
        visibleConversations.filter((c) => !conversationIsPinned(c)),
        agentByKey,
      ),
    [visibleConversations, agentByKey],
  );
  // conversation agents: custom agents + conversational built-ins (role=assistant,
  // e.g. Auto / penetration testing). The orchestration built-ins (goals/planner/mainagent/worker)
  // are task-specific and stay hidden from the chat page.
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const conversation of convs) {
      counts.set(conversation.agent_key, (counts.get(conversation.agent_key) ?? 0) + 1);
    }
    // Include historical sources even if their Agent has since been disabled or deleted.
    const keys = new Set([...chatAgents.map((agent) => agent.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys]
      .map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  }, [convs, chatAgents, agentByKey, agentFilter]);
  const conversationCountLabel =
    agentFilter === null ? `${convs.length} total` : `${filteredConversations.length} / ${convs.length}`;

  function changeAgentFilter(key: string | null) {
    setAgentFilter(key);
    setVisibleConversationCount(CONVERSATION_LIST_PAGE);
    setSelectedConversationIds(new Set());
    setBulkDeleteOpen(false);
    setRenamingId(null);
  }

  const selectedConversationCount = selectedConversationIds.size;
  const allConversationsSelected =
    filteredConversations.length > 0 && selectedConversationCount === filteredConversations.length;
  const someConversationsSelected = selectedConversationCount > 0 && !allConversationsSelected;
  let conversationHeaderChecked: boolean | "indeterminate" = false;
  if (allConversationsSelected) conversationHeaderChecked = true;
  else if (someConversationsSelected) conversationHeaderChecked = "indeterminate";

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    setSelectedConversationIds((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  function toggleAllConversations(checked: boolean) {
    setSelectedConversationIds(
      checked ? new Set(filteredConversations.map((conversation) => conversation.id)) : new Set(),
    );
  }

  function exitSelectionMode() {
    setSelectionMode(false);
    setSelectedConversationIds(new Set());
  }

  const del = React.useCallback(
    async (id: number) => {
      try {
        await api.deleteConversation(id);
        setSelectedId((current) => (current === id ? null : current));
        setSelectedConversationIds((current) => {
          if (!current.has(id)) return current;
          const next = new Set(current);
          next.delete(id);
          return next;
        });
        void reloadConvs();
      } catch (e) {
        toast.error("Delete failed: " + (e as Error).message);
      }
    },
    [reloadConvs],
  );

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (ids.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? "conversation not found" });
        }
      }
      if (deleted.has(selectedId ?? -1)) selectConversation(null);
      setSelectedConversationIds((current) => {
        const next = new Set(current);
        for (const id of deleted) next.delete(id);
        return next;
      });
      if (deleted.size > 0) toast.success(`Deleted ${deleted.size} conversations`);
      if (failed.length > 0) {
        const details = failed
          .slice(0, 3)
          .map((item) => `#${item.id} (${item.error})`)
          .join("; ");
        toast.error(`Failed to delete ${failed.length} conversations: ${details}${failed.length > 3 ? " etc." : ""}`);
      }
      setBulkDeleteOpen(false);
      // Fully successful → return to the clean list; keep selection mode on if
      // some failed so the user can retry the remaining ones.
      if (failed.length === 0) setSelectionMode(false);
      void reloadConvs();
    } catch (error) {
      toast.error(`Bulk delete failed: ${(error as Error).message}`);
      void reloadConvs();
    } finally {
      setBulkDeleting(false);
    }
  }

  const togglePinned = React.useCallback(
    async (conversation: Conversation) => {
      const pinned = conversationIsPinned(conversation);
      try {
        await api.pinConversation(conversation.id, !pinned);
        void reloadConvs();
      } catch (e) {
        toast.error(`Failed to ${pinned ? "unpin" : "pin"}: ${(e as Error).message}`);
      }
    },
    [reloadConvs],
  );

  const startRename = React.useCallback((c: Conversation) => {
    setRenamingId(c.id);
    setRenameText(c.title || "");
  }, []);
  const commitRename = React.useCallback(
    async (id: number, value: string) => {
      const title = value.trim();
      setRenamingId(null);
      if (!title) return;
      try {
        await api.renameConversation(id, title);
        void reloadConvs();
      } catch (e) {
        toast.error("Rename failed: " + (e as Error).message);
      }
    },
    [reloadConvs],
  );
  const handleForkCreated = React.useCallback(
    (forked: Conversation) => {
      if (agentFilter !== null && agentFilter !== forked.agent_key) setAgentFilter(null);
      setConvs((prev) => {
        if (prev.some((item) => item.id === forked.id)) return prev;
        const firstUnpinned = prev.findIndex((item) => !conversationIsPinned(item));
        const insertAt = firstUnpinned < 0 ? prev.length : firstUnpinned;
        return [...prev.slice(0, insertAt), forked, ...prev.slice(insertAt)];
      });
      selectConversation(forked.id);
      void reloadConvs();
    },
    [agentFilter, selectConversation, reloadConvs],
  );

  const forkFromSidebar = React.useCallback(
    async (c: Conversation) => {
      try {
        const forked = await api.forkConversation(c.id);
        toast.success(`Fork แชท "${c.title || `#${c.id}`}" เรียบร้อย (#${forked.id})`);
        handleForkCreated(forked);
      } catch (e) {
        toast.error("Fork failed: " + (e as Error).message);
      }
    },
    [handleForkCreated],
  );

  const cancelRename = React.useCallback(() => setRenamingId(null), []);

  return (
    <div
      data-content-padding="false"
      className="flex h-full min-h-0 min-w-0 flex-1 flex-col overflow-hidden p-3 sm:p-4 md:p-5"
    >
      <div className="grid h-full min-h-0 min-w-0 flex-1 grid-cols-1 grid-rows-[minmax(10rem,15rem)_minmax(0,1fr)] gap-3 md:grid-cols-[18rem_minmax(0,1fr)] md:grid-rows-[minmax(0,1fr)] md:gap-4">
        {/* left: conversation list */}
        <div className="bg-card flex h-full min-h-0 flex-col overflow-hidden rounded-lg border">
          <div className="flex flex-col gap-2 border-b p-2">
            <Button size="sm" className="w-full" onClick={() => selectConversation(null)}>
              <PlusIcon /> New conversation
            </Button>
            <div className="relative">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={sidebarQuery}
                onChange={(e) => setSidebarQuery(e.target.value)}
                placeholder="ค้นหาชื่อแชทหรือ #id…"
                className="h-8 pr-7 pl-8 text-xs"
              />
              {sidebarQuery && (
                <button
                  type="button"
                  onClick={() => setSidebarQuery("")}
                  className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  aria-label="ล้างคำค้นหาแชท"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
            <Select
              value={agentFilter === null ? "all" : `agent:${agentFilter}`}
              onValueChange={(value) => changeAgentFilter(value === "all" ? null : value.slice(6))}
              disabled={bulkDeleting}
            >
              <SelectTrigger size="sm" className="w-full min-w-0" aria-label="Filter conversations by agent">
                <Bot />
                <SelectValue placeholder="All agents" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">All agents</SelectItem>
                  {agentFilterOptions.map((agent) => (
                    <SelectItem key={agent.key} value={`agent:${agent.key}`}>
                      {agent.name} ({agent.count})
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {convs.length > 0 &&
              (selectionMode ? (
                <div className="flex items-center gap-2 px-1">
                  <Checkbox
                    checked={conversationHeaderChecked}
                    onCheckedChange={(checked) => toggleAllConversations(checked === true)}
                    aria-label="Select all conversations matching the current filter"
                    disabled={filteredConversations.length === 0 || bulkDeleting}
                  />
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {selectedConversationCount > 0 ? `${selectedConversationCount} selected` : conversationCountLabel}
                  </span>
                  {selectedConversationCount > 0 && (
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={bulkDeleting}
                      onClick={() => setBulkDeleteOpen(true)}
                    >
                      <Trash2Icon data-icon="inline-start" />
                      Delete
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={exitSelectionMode}>
                    Done
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-2 px-1">
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {conversationCountLabel}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-muted-foreground"
                    onClick={() => setSelectionMode(true)}
                    disabled={filteredConversations.length === 0}
                  >
                    <ListChecksIcon data-icon="inline-start" />
                    Select
                  </Button>
                </div>
              ))}
          </div>
          <ScrollArea
            key={agentFilter === null ? "all" : `agent:${agentFilter}`}
            type="auto"
            className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!"
          >
            <div className="flex min-w-0 flex-col gap-0.5 p-2">
              {filteredConversations.length === 0 && (
                <p className="text-muted-foreground px-2 py-6 text-center text-xs">
                  {agentFilter === null ? "No conversations yet" : "No conversations for this agent"}
                </p>
              )}
              {pinnedConversations.map((c) => (
                <ConversationItem
                  key={c.id}
                  conv={c}
                  agent={agentByKey.get(c.agent_key)}
                  active={selectedId === c.id}
                  renaming={renamingId === c.id}
                  renameText={renamingId === c.id ? renameText : ""}
                  onSelect={selectConversation}
                  onStartRename={startRename}
                  onRenameText={setRenameText}
                  onCommitRename={commitRename}
                  onCancelRename={cancelRename}
                  onTogglePinned={togglePinned}
                  onFork={forkFromSidebar}
                  onDelete={del}
                  selectionMode={selectionMode}
                  selectedForDelete={selectedConversationIds.has(c.id)}
                  onSelectedForDeleteChange={toggleConversationSelected}
                />
              ))}
              {agentGroups.map((group) => {
                const collapsed = collapsedAgents.has(group.key);
                return (
                  <React.Fragment key={group.key}>
                    <AgentGroupHeader
                      group={group}
                      collapsed={collapsed}
                      hasActive={group.conversations.some((c) => c.id === selectedId)}
                      onToggle={toggleAgentCollapsed}
                    />
                    {!collapsed &&
                      group.conversations.map((c) => (
                        <ConversationItem
                          key={c.id}
                          conv={c}
                          agent={agentByKey.get(c.agent_key)}
                          showAgent={false}
                          active={selectedId === c.id}
                          renaming={renamingId === c.id}
                          renameText={renamingId === c.id ? renameText : ""}
                          onSelect={selectConversation}
                          onStartRename={startRename}
                          onRenameText={setRenameText}
                          onCommitRename={commitRename}
                          onCancelRename={cancelRename}
                          onTogglePinned={togglePinned}
                          onFork={forkFromSidebar}
                          onDelete={del}
                          selectionMode={selectionMode}
                          selectedForDelete={selectedConversationIds.has(c.id)}
                          onSelectedForDeleteChange={toggleConversationSelected}
                        />
                      ))}
                  </React.Fragment>
                );
              })}
              {visibleConversationCount < filteredConversations.length && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="mt-1 w-full"
                  onClick={() => setVisibleConversationCount((count) => count + CONVERSATION_LIST_PAGE)}
                >
                  Load more
                </Button>
              )}
            </div>
          </ScrollArea>
        </div>

        {/* right: chat view */}
        <div className="bg-card flex h-full min-h-0 min-w-0 flex-col overflow-hidden rounded-lg border">
          {selected ? (
            <ChatView
              key={selected.id}
              conv={selected}
              agents={agents}
              profiles={profiles}
              initial={pendingByConv[selected.id]}
              onTitleMaybeChanged={reloadConvs}
              onConvUpdated={reloadConvs}
              onSelectConversation={selectConversation}
              onForkCreated={handleForkCreated}
            />
          ) : sourceRequested ? (
            <div role="status" className="p-6 text-sm text-muted-foreground">
              {convsLoaded ? "The conversation has been deleted" : "Loading the conversation…"}
            </div>
          ) : (
            <DraftChat
              agents={chatAgents}
              profiles={profiles}
              onStarted={(c, pending) => {
                if (agentFilter !== null && agentFilter !== c.agent_key) changeAgentFilter(null);
                // Insert the new conversation immediately so `selected` resolves to
                // it on this render (switching to ChatView right away, before the
                // async reloadConvs lands); reloadConvs then reconciles titles etc.
                if (pending) setPendingByConv((p) => ({ ...p, [c.id]: pending }));
                setConvs((prev) => {
                  if (prev.some((item) => item.id === c.id)) return prev;
                  const firstUnpinned = prev.findIndex((item) => !conversationIsPinned(item));
                  const insertAt = firstUnpinned < 0 ? prev.length : firstUnpinned;
                  return [...prev.slice(0, insertAt), c, ...prev.slice(insertAt)];
                });
                setSelectedId(c.id);
                void reloadConvs();
              }}
            />
          )}
        </div>
      </div>
      <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {selectedConversationCount} selected conversations?</AlertDialogTitle>
            <AlertDialogDescription>Conversation messages and execution records will be deleted with them. This action cannot be undone.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting || selectedConversationCount === 0}
              onClick={(event) => {
                event.preventDefault();
                void deleteSelectedConversations();
              }}
            >
              {bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
              {bulkDeleting ? "Deleting" : "Confirm delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
