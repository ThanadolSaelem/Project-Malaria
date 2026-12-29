// Real backend client. /artex-api/* is proxied to the ARTEX Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import { requestArtexLogin } from "@/lib/unified-auth-navigation";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  AuditHealth,
  ChainVerification,
  ComputerUseSessionState,
  ComputerUseSettings,
  ComputerUseStatus,
  DetectionRule,
  LabRun,
  LabScenario,
  LabSummary,
  LocalGateway,
  PolicyDecision,
  PolicyDecisionSummary,
  RegressionGate,
  ReleaseDiff,
  ReleaseKeyStatus,
  ReleasePackage,
  RuleImport,
  RuleStatus,
  RuleVersion,
  RuntimePolicy,
  SecurityEvent,
  SecurityFinding,
  SecurityRole,
  SecuritySource,
  SecurityUser,
  SourceSyncRun,
  StixImportResult,
  TaskCredential,
  TaskCredentialInput,
  TaxiiCollection,
  ThreatIndicator,
  UpgradeProposal,
  ValidationPlan,
  ValidationReport,
  ValidationRun,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConversationExportResponse,
  ConversationLink,
  ConversationPipelineSyncResponse,
  ConversationSearchHit,
  ConversationTurnSummary,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PromptVar,
  PromptVersion,
  SessionTokenUsage,
  Settings,
  Severity,
  SharedContextResponse,
  SkillCall,
  SkillItem,
  SSProject,
  SSTask,
  Stats,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskGoal,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

const ARTEX_API_PREFIX = "/artex-api";

function artexPath(path: string): string {
  if (path === ARTEX_API_PREFIX || path.startsWith(`${ARTEX_API_PREFIX}/`)) return path;
  const nativePath = path === "/api" || path.startsWith("/api/")
    ? path
    : `/api${path.startsWith("/") ? path : `/${path}`}`;
  return `${ARTEX_API_PREFIX}${nativePath}`;
}

function upstreamArtexPath(path: string): string {
  if (path === ARTEX_API_PREFIX) return "/api";
  if (path.startsWith(`${ARTEX_API_PREFIX}/`)) {
    const suffix = path.slice(ARTEX_API_PREFIX.length);
    return suffix === "/" || (!suffix.startsWith("/api/") && suffix !== "/api") ? `/api${suffix}` : suffix;
  }
  return path === "/api" || path.startsWith("/api/") ? path : `/api${path.startsWith("/") ? path : `/${path}`}`;
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(artexPath(path), {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    if (typeof window !== "undefined") {
      localStorage.removeItem("artex_token");
      document.cookie = "artex_token=; path=/; max-age=0";
      requestArtexLogin();
    }
    throw new Error("Unauthorized");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new Error(message);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/artex-api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/artex-api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// Token is appended as ?token= because SSE can't carry cookies cross-origin.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# ARTEX Penetration Test Report — Acme Corp

## Overview
- Scope: acme.com (incl. www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (High 3 · Medium 3 · Low 2)
- Engine mode: exploring

## Key findings
1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full backend takeover.
2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= → can read other users' orders without authorization (incl. phone numbers/addresses).
4. **[Medium] Reflected XSS**, **exposed .git source**, **login without rate limiting**.

## Recommendations
- Enforce admin password changes + enable MFA and ban default credentials.
- Parameterize search endpoint queries and encode output.
- Add object-level authorization checks to the API (IDOR) and rotate to a strong JWT secret.

> (demo) This report is generated from mock data for UI demonstration only.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  const directDev = process.env.NEXT_PUBLIC_SSE_BASE === undefined && process.env.NODE_ENV !== "production";
  const streamPath = directDev ? upstreamArtexPath(path) : artexPath(path);
  const token = getToken();
  const sep = streamPath.includes("?") ? "&" : "?";
  return token ? `${base}${streamPath}${sep}token=${encodeURIComponent(token)}` : `${base}${streamPath}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the findings page filters into a query string. List /
// groups / asset tree / export all share this one copy; add new filters only here (the backend parses only this one too).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.verificationStatus && q.verificationStatus !== "all") p.set("verification_status", q.verificationStatus);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.decided_by) query.set("decided_by", filter.decided_by);
  return query.toString();
}

export const api = {
  // Backend application version (injected via ldflags at release, default "dev").
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string, setupToken: string) =>
    post<{ token: string }>("/auth/init", { password, setup_token: setupToken }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    credentials?: TaskCredentialInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = the backend normalizes to the default 600 (10min)
      coverage_enabled: input.coverageEnabled ?? true, // on by default; false disables the asset coverage feature
      intercept_rules: input.interceptRules ?? [], // task-level asset interception rules
      credentials: input.credentials ?? [], // test accounts declared at creation; an empty password = the agent generates and records it (#3)
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  taskCredentials: (id: string) => get<TaskCredential[]>(`/tasks/${id}/credentials`).then((r) => arr(r)),
  addTaskCredential: (id: string, input: TaskCredentialInput) =>
    post<TaskCredential>(`/tasks/${id}/credentials`, input),
  deleteTaskCredential: (id: string, cid: number) => del(`/tasks/${id}/credentials/${cid}`),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // omitting categoryId / undefined = move out of the category (the backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel only: soft (default, soft delete, intent set to deleted + deletion reason recorded) | hard (real delete, cascades to exclusive descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Rerun an intent that did not succeed (blocked/exhausted/stopped): set back to open, and a worker re-claims and reruns it from scratch.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Batch-rerun every blocked intent of this task (one-click retry all when a single network/LLM outage blocked several).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough estimate, for reference): share of in-scope assets touched by facts + total/tested per type.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // whether the asset coverage feature is on; when false the other fields are zero values
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: every in-scope asset + root-domain/company nodes used for connection, with tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // Global llm_usage aggregate (the dashboard's new token view): totals per profile + daily buckets.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- Goal management (overview) ----
  // All goals of this task (text/vulnclass/state).
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // Manually add a goal: write it into the graph, notify the planner, revive the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually edit goal text (and vulnclass): notify the planner it changed "from old to new", revive the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Manually delete a goal (hard delete): notify the planner; deleting does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraints management (overview) ----
  // All operation constraints of this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Add a constraint (no planner notification; the next planning round reads it naturally).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Edit a constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete a constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- Task-level asset interception/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // Test scope list of this task (including scopes inherited from source tasks).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // Manually add one test scope row (kind=company/root_domain/subdomain/ip/cidr).
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // Delete one test scope row of this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // Intents / facts / findings of an asset within this task (for the coverage graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(artexPath(`/workspace/upload?path=${encodeURIComponent(dir)}`), {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) Sample download content of ${path}.`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await fetch(artexPath(`/workspace/download?path=${encodeURIComponent(path)}`), {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(`Download failed: ${r.status}`);
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (company + asset scope; the single source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree fetches the left-side tree of the "by asset" view: only assets with
  // findings and their ancestors, nodes carrying subtree aggregate counts. Not paginated — the tree is a navigation structure, fetched in one go.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // exportFindings triggers the findings page export and downloads the file. scope=selected
  // sends ids (a finding_id list); scope=filtered sends the current filters (the FindingQuery filter fields); scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(artexPath(`/exploration/findings/export?${p.toString()}`), {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // Prefer the backend's Content-Disposition for the filename; fall back to a default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      artexPath(
        `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      ),
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "Download failed" }));
      throw new Error(error.error ?? "Download failed");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // Vulnerability lineage: the subgraph (nodes + edges) from the vulnerability node back to the task's initial node.
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Save a vulnerability's name/class/severity in one call (inline edit in the findings list); only present fields are sent.
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete a vulnerability: removes the findings record + the source exploration node (gone from the findings list, the task findings tab, and the exploration graph together).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: exploration nodes paginated by creation order on the server (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- Vulnerability IM push ----
  // Channels are multi-instance resources (several bots of the same kind, each with its own
  // filter rules), so they form their own group instead of the flat settings key/value store.
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () =>
    get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: submit only the fields to change. Passing a masked config value back as-is means "keep the current value".
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Send a test message synchronously; on failure the backend returns the channel's raw error for configuration troubleshooting.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(artexPath(`/report${tq(task)}`), {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Option 1, file upload: lands in the session/task working directory uploads/, returning a relative path the agent can Read.
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(artexPath(`/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`), {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  chatUploadFolder: async (scope: "task" | "session" | "staging", id: string, folderName: string, files: File[]) => {
    const fd = new FormData();
    fd.append("folder_name", folderName);
    for (const f of files) {
      const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      fd.append("relpath", rel);
      fd.append("file", f);
    }
    const token = getToken();
    const r = await fetch(artexPath(`/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`), {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Folder upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[]; workspace_path?: string }>;
  },
  listChatWorkspaces: () =>
    get<{
      ok: boolean;
      active_workspace_path?: string;
      folders: { name: string; path: string; group: string; file_count: number; total_bytes: number }[];
    }>("/chat/workspaces"),
  attachChatWorkspace: (path: string, conversationId?: number) =>
    post<{ ok: boolean; attachment: ChatAttachment; workspace_path: string }>("/chat/attach-workspace", {
      path,
      conversation_id: conversationId ?? 0,
    }),

  // ---- Enterprise AppScan-Inspired Governance ----
  enterpriseTaskOverview: (taskId: string | number) =>
    get<{
      ok: boolean;
      task_id: number;
      gate: {
        task_id: number;
        gate_status: string;
        exit_code: string;
        exit_reason: string;
        checks: { name: string; passed: boolean; detail: string }[];
        evaluated_by: string;
        evaluated_at: string;
      } | null;
      profile: {
        task_id: number;
        scan_mode: string;
        scan_engine?: "deep" | "quick" | string;
        quick_model_profile_id?: number;
        quick_gates?: string[];
        gate_results?: {
          gate_id: string;
          gate_name: string;
          phase: string;
          intent_id?: number;
          outcome: string;
          stage: string;
          duration_ms: number;
          summary: string;
          failure_code?: string;
          failure_detail?: string;
          findings_count: number;
          assets_count: number;
          visited_pages?: number;
          requests_sent?: number;
          tools_used?: string[];
          ai_used: boolean;
          model_used?: string;
          finished_at?: string;
        }[];
        telemetry?: {
          scan_kind?: "dast" | "sast" | string;
          visited_pages: number;
          requests_sent: number;
          files_scanned?: number;
          files_skipped?: number;
          dependencies_count?: number;
          languages?: string[];
          current_phase?: string;
          current_gate?: string;
          active_tools?: string[];
          findings_total: number;
          soft404_calibrated?: boolean;
          soft404_suppressed?: number;
          trust_score?: number;
          assurance_level?: string;
          exit_code?: string;
          updated_at?: string;
        } | null;
        source_path?: string;
        quick_running?: boolean;
        baseline_task_id?: number;
        bundle_id?: number;
        is_reference_baseline: boolean;
      } | null;
      quick_scan_gates?: {
        id: string;
        name: string;
        phase: string;
        description: string;
      }[];
      sast_gates?: {
        id: string;
        name: string;
        phase: string;
        description: string;
      }[];
      engine_capabilities?: {
        id: string;
        name: string;
        category: string;
        ready: boolean;
        detail: string;
      }[];
      iast_events?: {
        id: number;
        task_id: number;
        runtime: string;
        service?: string;
        route: string;
        method: string;
        vulnclass: string;
        severity: string;
        sink: string;
        parameter?: string;
        evidence: string;
        sanitized: boolean;
        finding_id?: number;
        created_at: string;
      }[];
      quick_scan_running?: boolean;
      quick_scan_model_profile_id?: number;
      correlation: {
        task_id: number;
        baseline_task_id?: number;
        total: number;
        new_count: number;
        open_count: number;
        in_progress_count: number;
        reopened_count: number;
        noise_count: number;
        fixed_count: number;
        auto_suppressed_noise: number;
        auto_marked_fixed: number;
        fix_group_count: number;
      } | null;
      fix_groups: {
        fix_group_key: string;
        type: string;
        subject: string;
        highest_severity: string;
        total_count: number;
        active_count: number;
        noise_count: number;
        fixed_count: number;
        cves?: string[];
        finding_ids: number[];
        vuln_classes: string[];
        remediation_hint: string;
      }[];
      findings: {
        id: number;
        task_id?: number;
        vulnclass: string;
        name: string;
        severity: string;
        summary: string;
        evidence: string;
        status: string;
        fingerprint: string;
        triage_status: string;
        triage_note: string;
        fix_group_key: string;
        fix_group_type: string;
        fix_group_subject: string;
        vex_status: string;
        vex_justification: string;
        seen_count: number;
        cves?: string[];
        created_at: string;
      }[];
      bundle: {
        id: number;
        name: string;
        target_pattern: string;
        auth_type: string;
        auth_config: Record<string, unknown>;
        openapi_path: string;
        postman_path: string;
        manual_explore_path?: string;
        test_policy: string;
        exclude_paths: string[];
        rate_limit_rps: number;
        notes: string;
      } | null;
      baselines: {
        task_id: number;
        name: string;
        description: string;
        scan_mode: string;
        asset_count: number;
        finding_count: number;
      }[];
      bundles: {
        id: number;
        name: string;
        target_pattern: string;
        auth_type: string;
        auth_config: Record<string, unknown>;
        openapi_path: string;
        postman_path: string;
        manual_explore_path?: string;
        test_policy: string;
        exclude_paths: string[];
        rate_limit_rps: number;
        notes: string;
      }[];
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/overview`),
  enterpriseEvaluateGate: (taskId: string | number) =>
    post<{ ok: boolean }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/gate/evaluate`, {}),
  enterpriseOverrideGate: (taskId: string | number, body: { gate_status: string; exit_code?: string; exit_reason?: string }) =>
    post<{ ok: boolean }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/gate/override`, body),
  enterpriseCorrelateTask: (taskId: string | number) =>
    post<{ ok: boolean }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/correlate`, {}),
  enterpriseTriageFinding: (
    findingId: number,
    body: {
      triage_status?: string;
      triage_note?: string;
      vex_status?: string;
      vex_justification?: string;
      fix_group_key?: string;
    },
  ) => patch<{ ok: boolean }>(`/enterprise/findings/${findingId}/triage`, body),
  enterpriseUpdateScanProfile: (
    taskId: string | number,
    body: {
      scan_mode?: string;
      scan_engine?: "deep" | "quick";
      quick_model_profile_id?: number;
      quick_gates?: string[];
      baseline_task_id?: number;
      bundle_id?: number;
      is_reference_baseline?: boolean;
    },
  ) => post<{ ok: boolean; baseline_assets_inherited?: number }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/scan-profile`, body),
  enterpriseRunScanOperation: (
    taskId: string | number,
    body: {
      operation: string;
      scan_engine?: "deep" | "quick";
      template_id?: string;
      quick_model_profile_id?: number;
      quick_gates?: string[];
      source_path?: string;
      baseline_task_id?: number;
      bundle_id?: number;
    },
  ) => post<{ ok: boolean; message?: string; scan_engine?: string; planned_gates?: string[]; quick_model?: string }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/operation`, body),
  enterpriseListBundles: () =>
    get<{
      ok: boolean;
      bundles: {
        id: number;
        name: string;
        target_pattern: string;
        auth_type: string;
        auth_config: Record<string, unknown>;
        openapi_path: string;
        postman_path: string;
        manual_explore_path?: string;
        test_policy: string;
        exclude_paths: string[];
        rate_limit_rps: number;
        notes: string;
      }[];
    }>("/enterprise/bundles"),
  enterpriseSaveBundle: (body: Record<string, unknown>) => post<{ ok: boolean; id: number }>("/enterprise/bundles", body),
  enterpriseDeleteBundle: (id: number) => del<{ ok: boolean }>(`/enterprise/bundles/${id}`),
  enterpriseUploadBundleSpec: async (kind: string, file: File) => {
    const fd = new FormData();
    fd.append("kind", kind);
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(artexPath("/enterprise/bundles/upload-spec"), {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Spec upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ ok: boolean; path: string; name: string; size: number }>;
  },
  enterpriseAttachBundle: (body: { bundle_id: number; task_id?: number; conversation_id?: number }) =>
    post<{ ok: boolean; bundle_id: number }>("/enterprise/bundles/attach", body),
  enterpriseDownloadIASTSDK: async (filename: string) => {
    const token = getToken();
    const r = await fetch(artexPath(`/enterprise/iast/sdks/${encodeURIComponent(filename)}`), {
      method: "GET",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) {
      throw new Error(`SDK download failed (${r.status}): ${await r.text()}`);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  // ---- 0security Clean-Room Parity & Enterprise Assurance Suite (Pillars 1–6) ----
  enterpriseVerifyAuditLedger: () =>
    get<{
      verification: {
        valid: boolean;
        schema_version: string;
        total_chained: number;
        legacy_unchained_count: number;
        head_seq: number;
        head_hash: string;
        broken_seq?: number;
        broken_reason?: string;
        verified_at: string;
      };
      anchors: {
        id: number;
        head_seq: number;
        head_hash: string;
        imprint_hex: string;
        anchor_mode: string;
        tsa_url?: string;
        created_at: string;
      }[];
      pubkey_hex: string;
      key_id: string;
    }>("/enterprise/audit-ledger/verify"),
  enterpriseAnchorAuditLedger: (tsaUrl?: string) =>
    post<{
      ok: boolean;
      warning?: string;
      receipt: {
        id: number;
        head_seq: number;
        head_hash: string;
        imprint_hex: string;
        anchor_mode: string;
        tsa_url?: string;
        created_at: string;
      };
    }>("/enterprise/audit-ledger/anchor", { tsa_url: tsaUrl ?? "" }),
  enterpriseDownloadAuditLedger: async (format: "ndjson" | "cef" | "syslog", limit = 500) => {
    const token = getToken();
    const r = await fetch(
      artexPath(`/enterprise/audit-ledger/export?format=${encodeURIComponent(format)}&limit=${limit}`),
      { headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) } },
    );
    if (!r.ok) throw new Error(`Audit export failed (${r.status}): ${await r.text()}`);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const ext = format === "cef" ? "cef" : format === "syslog" ? "log" : "ndjson";
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = `malaria_audit_ledger.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  enterpriseApplyRetention: (body: {
    audit_retention_days?: number;
    server_log_retention_days?: number;
    noise_finding_retention_days?: number;
    dry_run: boolean;
  }) =>
    post<{
      dry_run: boolean;
      audit_retention_days: number;
      server_log_retention_days: number;
      noise_finding_retention_days: number;
      expired_legacy_audit_count: number;
      expired_server_logs_count: number;
      expired_notification_count: number;
      expired_noise_findings_count: number;
      chained_audit_protected_count: number;
      executed_at: string;
    }>("/enterprise/retention/apply", body),
  enterpriseSignTaskEvidence: (taskId: string | number) =>
    post<{
      ok: boolean;
      task_id: number;
      pubkey_hex: string;
      envelope: {
        payloadType: string;
        payload: string;
        signatures: { keyid: string; sig: string }[];
      };
      statement: Record<string, unknown>;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/evidence/sign`, {}),
  enterpriseVerifyDSSE: (envelope: Record<string, unknown>, pubkeyHex?: string) =>
    post<{ valid: boolean; message: string; payload?: unknown }>("/enterprise/evidence/verify", {
      envelope,
      pubkey_hex: pubkeyHex ?? "",
    }),
  enterpriseGetSIEMConfig: () =>
    get<{
      config: {
        enabled: boolean;
        provider: string;
        url: string;
        token?: string;
        index?: string;
        verify_tls: boolean;
      };
      has_token: boolean;
    }>("/enterprise/siem/config"),
  enterpriseSaveSIEMConfig: (cfg: {
    enabled: boolean;
    provider: string;
    url: string;
    token?: string;
    index?: string;
    verify_tls?: boolean;
  }) => post<{ ok: boolean; provider: string; enabled: boolean }>("/enterprise/siem/config", cfg),
  enterprisePushSIEM: (body?: { limit?: number; dry_run?: boolean }) =>
    post<{
      ok: boolean;
      dry_run?: boolean;
      http_status?: number;
      provider: string;
      event_count: number;
      chain_head: string;
      note?: string;
      response?: string;
    }>("/enterprise/siem/push", body ?? {}),
  enterpriseDownloadTaskSARIF: async (taskId: string | number) => {
    const token = getToken();
    const r = await fetch(artexPath(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/export/sarif`), {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) throw new Error(`SARIF export failed (${r.status}): ${await r.text()}`);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = `malaria_task_${taskId}.sarif.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  enterpriseDownloadTaskSBOM: async (taskId: string | number, sourcePath?: string) => {
    const token = getToken();
    const qs = sourcePath ? `?source_path=${encodeURIComponent(sourcePath)}` : "";
    const r = await fetch(artexPath(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/export/sbom${qs}`), {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) throw new Error(`SBOM export failed (${r.status}): ${await r.text()}`);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = `malaria_task_${taskId}.cdx.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  enterpriseListFrameworkPacks: () =>
    get<{
      packs: {
        id: number;
        pack_id: string;
        name: string;
        version: string;
        jurisdiction: string;
        description: string;
        controls: { control_id: string; title: string; description: string; cwes?: string[]; severity_min?: string }[];
        signed_by: string;
        built_in: boolean;
      }[];
      total: number;
    }>("/enterprise/framework-packs"),
  enterpriseSaveFrameworkPack: (pack: {
    pack_id: string;
    name: string;
    version?: string;
    jurisdiction?: string;
    description?: string;
    controls: { control_id: string; title: string; description: string; cwes?: string[]; severity_min?: string }[];
  }) => post<{ ok: boolean; pack: Record<string, unknown>; pubkey_hex: string }>("/enterprise/framework-packs", pack),
  enterpriseRunCodeIndex: (
    taskId: string | number,
    body: { source_path: string; callers_of?: string; callees_of?: string; sink_filter?: string; persist_findings?: boolean },
  ) =>
    post<{
      ok: boolean;
      files_indexed: number;
      symbols_count: number;
      routes_count: number;
      traces: { route: string; sink_kind: string; call_chain: string[]; file: string; line: number; sanitized: boolean }[];
      variants: { symbol: string; file: string; line: number; sink_kind: string; callers: number }[];
      findings_recorded: number;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/code-index`, body),
  enterpriseRunModelScan: (taskId: string | number, body: { target_path: string; persist_findings?: boolean }) =>
    post<{
      ok: boolean;
      report: {
        root_dir: string;
        model_files: number;
        agent_configs: number;
        scanned_formats: string[];
        findings: { name: string; severity: string; rule_id?: string; cwe?: string; summary: string }[];
      };
      findings_recorded: number;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/modelscan`, body),
  enterpriseRunBinaryAudit: (taskId: string | number, body: { target_path: string; persist_findings?: boolean }) =>
    post<{
      ok: boolean;
      report: {
        target_path: string;
        binaries: { file: string; format: string; arch: string; nx_enabled: boolean; pie_enabled: boolean; full_relro?: boolean; stack_canary?: boolean }[];
        findings: { name: string; severity: string; rule_id?: string; cwe?: string; summary: string }[];
      };
      findings_recorded: number;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/binary-audit`, body),
  enterpriseVerifyFixInSandbox: (
    taskId: string | number,
    body: { source_path: string; patch_diff?: string; test_command?: string[] },
  ) =>
    post<{
      ok: boolean;
      verdict: string;
      sandbox_only: boolean;
      patch_applied: boolean;
      patch_message: string;
      before_traces: number;
      after_traces: number;
      test_ran: boolean;
      test_passed: boolean;
      test_exit: number;
      test_output: string;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/verify-fix`, body),

  // ---- Groups 1–4 Full Enterprise Parity APIs ----
  enterpriseTaskComplianceReport: (taskId: string | number, packId?: string, sign = false) => {
    const sp = new URLSearchParams();
    if (packId) sp.set("pack_id", packId);
    if (sign) sp.set("sign", "true");
    return get<{
      ok: boolean;
      task_id: number;
      active_findings: number;
      evaluated_at: string;
      framework_matrix: {
        pack_id: string;
        name: string;
        version: string;
        jurisdiction: string;
        signed_by: string;
        assessed?: boolean;
        total_controls: number;
        passed_controls: number;
        failed_controls: number;
        warn_controls: number;
        not_assessed_controls?: number;
        score_pct: number;
        controls: {
          control_id: string;
          title: string;
          description: string;
          status: "pass" | "fail" | "warn" | "not_assessed";
          severity_min: string;
          matched_findings: number[];
          matched_titles: string[];
        }[];
      }[];
      dsse_envelope?: Record<string, unknown>;
      pubkey_hex?: string;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/compliance-report?${sp.toString()}`);
  },
  enterpriseImportTaskSARIF: (taskId: string | number, sarifDoc: Record<string, unknown>) =>
    post<{ ok: boolean; parsed_results: number; findings_recorded: number }>(
      `/enterprise/tasks/${encodeURIComponent(String(taskId))}/import/sarif`,
      sarifDoc,
    ),
  enterpriseImportTaskSBOM: (taskId: string | number, sbomDoc: Record<string, unknown>) =>
    post<{ ok: boolean; format: string; components_count: number; findings_recorded: number }>(
      `/enterprise/tasks/${encodeURIComponent(String(taskId))}/import/sbom`,
      sbomDoc,
    ),
  enterpriseDownloadTaskSPDX: async (taskId: string | number, sourcePath?: string) => {
    const token = getToken();
    const qs = sourcePath ? `?source_path=${encodeURIComponent(sourcePath)}` : "";
    const r = await fetch(artexPath(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/export/spdx${qs}`), {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) throw new Error(`SPDX export failed (${r.status}): ${await r.text()}`);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = `malaria_task_${taskId}.spdx.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  enterpriseListSIEMSinks: () =>
    get<{
      sinks: {
        id: number;
        name: string;
        provider: string;
        url: string;
        token?: string;
        index_name: string;
        categories: string[];
        verify_tls: boolean;
        enabled: boolean;
        last_acked_seq: number;
        last_status: string;
        last_error: string;
      }[];
      total: number;
    }>("/enterprise/siem/sinks"),
  enterpriseSaveSIEMSink: (sink: {
    id?: number;
    name: string;
    provider: string;
    url: string;
    token?: string;
    index_name?: string;
    categories?: string[];
    verify_tls?: boolean;
    enabled: boolean;
  }) => post<{ ok: boolean; sink: Record<string, unknown> }>("/enterprise/siem/sinks", sink),
  enterpriseDeleteSIEMSink: (id: number) => del<{ ok: boolean }>(`/enterprise/siem/sinks/${id}`),
  enterpriseBackfillSIEM: (body?: { sink_id?: number; from_seq?: number; limit?: number }) =>
    post<{ ok: boolean; enqueued_batches: number; events_scanned: number; chain_head: string }>(
      "/enterprise/siem/backfill",
      body ?? {},
    ),
  enterpriseSIEMHealth: () =>
    get<{
      ok: boolean;
      ha_leader: boolean;
      worker_last_tick: string;
      ledger_head_seq: number;
      ledger_chain_valid: boolean;
      queue: { pending: number; delivered: number; dead_letter: number };
      sinks: {
        id: number;
        name: string;
        provider: string;
        enabled: boolean;
        last_status: string;
        last_error: string;
        last_acked_seq: number;
        lag_events: number;
      }[];
    }>("/enterprise/siem/health"),
  enterpriseHAStatus: () =>
    get<{
      ok: boolean;
      this_node_id: string;
      is_leader: boolean;
      leader_node: string;
      replica_count: number;
      coordination_scope?: string;
      single_instance_note?: string;
      nodes: { node_id: string; hostname: string; is_leader: boolean; lease_until: string; last_heartbeat: string }[];
    }>("/enterprise/ha/status"),
  enterpriseGetCentralPolicy: () =>
    get<{
      ok: boolean;
      signature_valid: boolean;
      policy: {
        policy_id: string;
        name: string;
        version: string;
        fail_on_severity: string;
        blocked_cwes: string[];
        required_gates: string[];
        max_suppressed: number;
        enforce_signed: boolean;
        signed_by: string;
      };
    }>("/enterprise/central-policy"),
  enterpriseSaveCentralPolicy: (policy: {
    policy_id?: string;
    name: string;
    version?: string;
    fail_on_severity: string;
    blocked_cwes: string[];
    required_gates?: string[];
    max_suppressed?: number;
    enforce_signed?: boolean;
  }) => post<{ ok: boolean; signature_valid: boolean; policy: Record<string, unknown> }>("/enterprise/central-policy", policy),
  enterpriseListTaskSuppressions: (taskId: string | number) =>
    get<{
      suppressions: {
        id: number;
        repo_path: string;
        fingerprint: string;
        rule_id: string;
        cwe: string;
        reason: string;
        approved_by: string;
        expires_at?: string;
        status: string;
      }[];
      total: number;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/suppressions`),
  enterpriseSyncTaskSuppressions: (
    taskId: string | number,
    body: {
      repo_path?: string;
      entries?: { fingerprint?: string; rule_id?: string; cwe?: string; reason: string; approved_by: string; expires_at?: string }[];
    },
  ) =>
    post<{ ok: boolean; source: string; active: number; expired: number; rejected: number }>(
      `/enterprise/tasks/${encodeURIComponent(String(taskId))}/suppressions/sync`,
      body,
    ),
  enterpriseListSentinels: () =>
    get<{
      sentinels: {
        id: number;
        name: string;
        provider: string;
        repo_url: string;
        local_path: string;
        branch: string;
        auto_fix_pr: boolean;
        enabled: boolean;
      }[];
      events: {
        id: number;
        sentinel_id: number;
        event_type: string;
        pr_number: string;
        commit_sha: string;
        findings_count: number;
        verdict: string;
        summary: string;
        created_at: string;
      }[];
    }>("/enterprise/sentinels"),
  enterpriseSaveSentinel: (body: {
    id?: number;
    name: string;
    provider: string;
    repo_url?: string;
    local_path?: string;
    branch?: string;
    webhook_secret?: string;
    auto_fix_pr?: boolean;
    enabled: boolean;
  }) => post<{ ok: boolean; sentinel: Record<string, unknown> }>("/enterprise/sentinels", body),
  enterpriseDeleteSentinel: (id: number) => del<{ ok: boolean }>(`/enterprise/sentinels/${id}`),
  enterpriseTriggerSentinel: (id: number, body?: { pr_number?: string; commit_sha?: string; changed_files?: string[] }) =>
    post<{ ok: boolean; event: { id: number; verdict: string; findings_count: number; summary: string } }>(
      `/enterprise/sentinels/${id}/trigger`,
      body ?? {},
    ),
  enterpriseGetTicketConfig: () =>
    get<{
      config: {
        enabled: boolean;
        provider: string;
        base_url: string;
        project_key: string;
        email?: string;
        token?: string;
        min_severity: string;
      };
    }>("/enterprise/tickets/config"),
  enterpriseSaveTicketConfig: (cfg: {
    enabled: boolean;
    provider: string;
    base_url: string;
    project_key: string;
    email?: string;
    token?: string;
    min_severity: string;
  }) => post<{ ok: boolean }>("/enterprise/tickets/config", cfg),
  enterpriseSyncTaskTickets: (taskId: string | number, dryRun = false) =>
    post<{ ok: boolean; dry_run: boolean; provider: string; synced: number; records: Record<string, unknown>[] }>(
      `/enterprise/tasks/${encodeURIComponent(String(taskId))}/tickets/sync`,
      { dry_run: dryRun },
    ),
  enterpriseGetSAMLConfig: () =>
    get<{
      config: {
        enabled: boolean;
        sp_entity_id: string;
        acs_url: string;
        idp_entity_id: string;
        idp_sso_url: string;
        idp_cert_pem: string;
        default_role: string;
        allow_jit_provisioning: boolean;
      };
      metadata_url: string;
      login_url: string;
    }>("/enterprise/saml/config"),
  enterpriseSaveSAMLConfig: (cfg: {
    enabled: boolean;
    sp_entity_id: string;
    acs_url: string;
    idp_entity_id: string;
    idp_sso_url: string;
    idp_cert_pem: string;
    default_role: string;
    allow_jit_provisioning: boolean;
  }) => post<{ ok: boolean }>("/enterprise/saml/config", cfg),
  enterpriseGetSCIMConfig: () =>
    get<{ enabled: boolean; has_token: boolean; base_url: string; updated_at: string }>("/enterprise/scim/config"),
  enterpriseSaveSCIMConfig: (body: { enabled: boolean; rotate_token?: boolean }) =>
    post<{ ok: boolean; enabled: boolean; has_token: boolean; base_url: string; bearer_token_once?: string }>(
      "/enterprise/scim/config",
      body,
    ),
  enterpriseListPlaybooks: (params?: { q?: string; task_id?: string | number; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set("q", params.q);
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.limit) sp.set("limit", String(params.limit));
    return get<{
      ok: boolean;
      total_store: number;
      embedding_status?: {
        enabled: boolean;
        online: boolean;
        mode: string;
        url: string;
        model: string;
        dim: number;
        playbooks_total: number;
        playbooks_neural: number;
        doc_chunks_total: number;
        doc_chunks_neural: number;
        last_error?: string;
      };
      playbooks: {
        id: number;
        fingerprint: string;
        title: string;
        tech_tags: string[];
        vuln_class: string;
        tactic: string;
        playbook_text: string;
        source_kind: string;
        source_task_id?: number;
        success_count?: number;
        hit_count?: number;
        skill_slug?: string;
        similarity?: number;
        created_at?: string;
        updated_at: string;
      }[];
    }>(`/enterprise/playbooks?${sp}`);
  },
  enterpriseSavePlaybook: (body: {
    fingerprint?: string;
    title: string;
    playbook_text: string;
    vuln_class?: string;
    tactic?: string;
    tech_tags?: string[];
    source_kind?: string;
    task_id?: number;
  }) => post<{ ok: boolean; total_store: number }>("/enterprise/playbooks", body),
  enterpriseSyncPlaybooks: (task_id = 0) =>
    post<{ ok: boolean; synced: number; total_store: number }>("/enterprise/playbooks/sync", { task_id }),
  enterpriseReembedPlaybooks: (force = false) =>
    post<{
      ok: boolean;
      playbooks_updated: number;
      doc_chunks_updated: number;
      elapsed_ms: number;
      embedding_status?: {
        enabled: boolean;
        online: boolean;
        mode: string;
        url: string;
        model: string;
        dim: number;
        playbooks_total: number;
        playbooks_neural: number;
        doc_chunks_total: number;
        doc_chunks_neural: number;
        last_error?: string;
      };
    }>("/enterprise/playbooks/reembed", { force }),
  enterpriseExportPlaybooks: () =>
    get<{
      ok: boolean;
      version: string;
      exported_at: string;
      count: number;
      playbooks: Record<string, unknown>[];
    }>("/enterprise/playbooks/export"),
  enterpriseImportPlaybooks: (playbooks: Record<string, unknown>[]) =>
    post<{ ok: boolean; imported: number; skipped: number; total_store: number }>("/enterprise/playbooks/import", {
      playbooks,
    }),
  enterpriseDeletePlaybook: (id: number) =>
    del<{ ok: boolean; deleted_id: number; total_store: number }>(`/enterprise/playbooks/${id}`),
  sandboxStatus: async (taskId: string | number) => {
    const r = await fetch(`/model-studio-api/sandboxes?task_id=${encodeURIComponent(String(taskId))}`, { cache: "no-store" });
    if (!r.ok) throw new Error(`Sandbox status failed: ${r.status}`);
    return r.json() as Promise<{
      ok: boolean;
      sandbox: {
        task_id: number;
        container: string;
        running: boolean;
        status: string;
        image: string;
        limits: { cpus: string; memory: string; pids: number };
        sandbox_dir: string;
        scratch_files: number;
        idle_minutes?: number;
        ttl_minutes: number;
        exec_count?: number;
        last_command?: string;
      };
    }>;
  },
  sandboxSpawn: async (taskId: string | number, ttlMinutes = 90) => {
    const r = await fetch("/model-studio-api/sandboxes/spawn", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, ttl_minutes: ttlMinutes }),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  sandboxExec: async (taskId: string | number, command: string, timeoutSec = 60) => {
    const r = await fetch("/model-studio-api/sandboxes/exec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, command, timeout_sec: timeoutSec }),
    });
    return r.json() as Promise<{
      ok: boolean;
      exit_code?: number;
      duration_ms?: number;
      stdout?: string;
      stderr?: string;
      error?: string;
      container?: string;
    }>;
  },
  sandboxDestroy: async (taskId: string | number, wipeFiles = false) => {
    const r = await fetch("/model-studio-api/sandboxes/destroy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, wipe_files: wipeFiles }),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  webDedupMine: async (body: {
    task_id?: number;
    target_url?: string;
    urls?: string[] | string;
    mine_js?: boolean;
    use_spa_hydration?: boolean;
    use_wayback?: boolean;
    max_per_pattern?: number;
  }) => {
    const r = await fetch("/model-studio-api/web-intel/dedup-mine", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json() as Promise<{
      ok: boolean;
      dedup: {
        input_count: number;
        unique_patterns: number;
        kept_count: number;
        collapsed_count: number;
        savings_percent: number;
        kept_urls: string[];
        patterns: { pattern: string; count: number; representative: string; samples: string[]; collapsed: number }[];
      };
      js_mining: {
        enabled: boolean;
        spa_hydration_used?: boolean;
        spa_xhr_count?: number;
        wayback_used?: boolean;
        wayback_count?: number;
        js_files_scanned: { url: string; status: number; bytes: number; endpoints_found: number }[];
        mined_count: number;
        endpoints: { endpoint: string; pattern: string; source: string }[];
      };
      warnings: string[];
    }>;
  },
  listSkepticalVerdicts: async (taskId: string | number) => {
    const r = await fetch(`/model-studio-api/web-intel/verdicts?task_id=${encodeURIComponent(String(taskId))}`, {
      cache: "no-store",
    });
    if (!r.ok) throw new Error(`Verdicts fetch failed: ${r.status}`);
    return r.json() as Promise<{
      ok: boolean;
      task_id: number;
      count: number;
      verdicts: Record<
        string,
        {
          score: number;
          skeptic_score?: number;
          auditor_score?: number;
          fp_confidence?: number;
          threshold: number;
          passed_threshold: boolean;
          verdict: "confirmed" | "needs_verification" | "likely_false_positive";
          judge_source: string;
          deterministic?: {
            triggered_codes: string[];
            reasons_th: string[];
            penalty: number;
            hard_fp_triggers: number;
            force_fp: boolean;
          };
          q_learning?: {
            learned_fp_risk: number;
            learned_penalty: number;
            matched_patterns: { key: string; q_fp: number; fp_count: number; tp_count: number }[];
          };
          reasoning_th: string;
          fp_signals: string[];
          missing_evidence: string[];
          recommended_checks: string[];
          vision?: {
            ok: boolean;
            model?: string;
            visual_confirmed?: boolean;
            visual_score?: number;
            page_observation?: string;
            evidence_match?: string;
            reasoning_th?: string;
            error?: string;
          } | null;
          vision_note?: string;
          evaluated_at: string;
        }
      >;
    }>;
  },
  skepticalJudge: async (body: {
    task_id?: number;
    finding_id?: string;
    title: string;
    vuln_class?: string;
    severity?: string;
    summary?: string;
    evidence: string;
    screenshot_b64?: string;
    screenshot_mime?: string;
    capture_url?: string;
    use_vision?: boolean;
    use_llm?: boolean;
  }) => {
    const r = await fetch("/model-studio-api/web-intel/skeptical-judge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json() as Promise<{
      ok: boolean;
      score: number;
      skeptic_score?: number;
      auditor_score?: number;
      fp_confidence?: number;
      threshold: number;
      passed_threshold: boolean;
      verdict: "confirmed" | "needs_verification" | "likely_false_positive";
      judge_source: string;
      deterministic?: {
        triggered_codes: string[];
        reasons_th: string[];
        penalty: number;
        hard_fp_triggers: number;
        force_fp: boolean;
      };
      q_learning?: {
        learned_fp_risk: number;
        learned_penalty: number;
        matched_patterns: { key: string; q_fp: number; fp_count: number; tp_count: number }[];
      };
      reasoning_th: string;
      fp_signals: string[];
      missing_evidence: string[];
      recommended_checks: string[];
      vision?: {
        ok: boolean;
        model?: string;
        visual_confirmed?: boolean;
        visual_score?: number;
        page_observation?: string;
        evidence_match?: string;
        reasoning_th?: string;
        error?: string;
      } | null;
      vision_note?: string;
      evaluated_at: string;
    }>;
  },
  autoJudgeTask: async (taskId: string | number, useLlm = true, force = false) => {
    const r = await fetch("/model-studio-api/web-intel/auto-judge-task", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, use_llm: useLlm, force }),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json() as Promise<{
      ok: boolean;
      task_id: number;
      total_findings: number;
      judged_now: number;
      counts: { confirmed: number; needs_verification: number; likely_false_positive: number };
      verdicts: Record<string, Awaited<ReturnType<typeof api.skepticalJudge>>>;
    }>;
  },
  getFpMemory: async () => {
    const r = await fetch("/model-studio-api/web-intel/fp-memory", { cache: "no-store" });
    if (!r.ok) throw new Error(`FP Memory fetch failed: ${r.status}`);
    return r.json() as Promise<{
      ok: boolean;
      alpha: number;
      ucb_c: number;
      total_feedback: number;
      total_fp: number;
      total_tp: number;
      pattern_count: number;
      patterns: {
        key: string;
        vuln_class: string;
        domain: string;
        waf: string;
        signal: string;
        q_fp: number;
        fp_count: number;
        tp_count: number;
        attempts: number;
        updated_at: string;
      }[];
      lessons: {
        ts: string;
        task_id: number;
        finding_id: string;
        label: string;
        vuln_class: string;
        domain: string;
        waf: string;
        signals: string[];
        title: string;
        lesson_th: string;
      }[];
    }>;
  },
  // ---- AntiFox-Merged Enterprise Delivery (RBAC, Audit, Project Docs RAG, Kill-Chain, Egress Proxy) ----
  authMe: () =>
    get<{
      ok: boolean;
      access: {
        username: string;
        display_name: string;
        is_admin: boolean;
        roles: string[];
        permissions: Record<string, boolean>;
        scope: string;
      };
    }>("/auth/me"),
  rbacRoles: () =>
    get<{
      ok: boolean;
      roles: {
        id: string;
        name: string;
        description: string;
        scope: string;
        permissions: string[];
        is_system: boolean;
        created_at: string;
      }[];
      permissions: { key: string; group: string; description: string }[];
    }>("/enterprise/rbac/roles"),
  rbacSaveRole: (body: { id?: string; name: string; description: string; scope: string; permissions: string[] }) =>
    post<{ ok: boolean; role: { id: string; name: string } }>("/enterprise/rbac/roles", body),
  rbacDeleteRole: (id: string) => del<{ ok: boolean }>(`/enterprise/rbac/roles/${encodeURIComponent(id)}`),
  rbacUsers: () =>
    get<{
      ok: boolean;
      users: {
        id: string;
        username: string;
        display_name: string;
        enabled: boolean;
        is_builtin: boolean;
        role_ids: string[];
        role_names: string[];
        created_at: string;
      }[];
    }>("/enterprise/rbac/users"),
  rbacCreateUser: (body: { username: string; display_name: string; password: string; role_ids: string[] }) =>
    post<{ ok: boolean }>("/enterprise/rbac/users", body),
  rbacUpdateUser: (id: string, body: { display_name?: string; enabled?: boolean; password?: string; role_ids?: string[] }) =>
    patch<{ ok: boolean }>(`/enterprise/rbac/users/${encodeURIComponent(id)}`, body),
  rbacDeleteUser: (id: string) => del<{ ok: boolean }>(`/enterprise/rbac/users/${encodeURIComponent(id)}`),
  auditLogs: (params?: { category?: string; actor?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.category) sp.set("category", params.category);
    if (params?.actor) sp.set("actor", params.actor);
    if (params?.limit) sp.set("limit", String(params.limit));
    return get<{
      ok: boolean;
      total: number;
      logs: {
        id: number;
        created_at: string;
        actor: string;
        category: string;
        action: string;
        result: string;
        ip: string;
        message: string;
        detail: Record<string, unknown>;
      }[];
    }>(`/enterprise/audit-logs?${sp.toString()}`);
  },
  knowledgeDocs: (taskId?: string | number, scope: "all" | "global" | "task" = "all") =>
    get<{
      ok: boolean;
      count: number;
      docs: {
        id: number;
        task_id?: number;
        scope: "global" | "task";
        title: string;
        filename: string;
        doc_kind: string;
        content_preview: string;
        inject_system_prompt: boolean;
        chunk_count: number;
        created_at: string;
      }[];
    }>(`/enterprise/knowledge/docs?task_id=${encodeURIComponent(String(taskId ?? 0))}&scope=${scope}`),
  uploadKnowledgeDoc: (body: {
    task_id?: number;
    title: string;
    filename?: string;
    doc_kind: string;
    content?: string;
    content_b64?: string;
    inject_system_prompt?: boolean;
  }) => post<{ ok: boolean; doc: { id: number; title: string; chunk_count: number } }>("/enterprise/knowledge/docs", body),
  deleteKnowledgeDoc: (id: number) => del<{ ok: boolean }>(`/enterprise/knowledge/docs/${id}`),
  searchKnowledge: (q: string, taskId?: string | number, limit = 6) =>
    get<{
      ok: boolean;
      query: string;
      count: number;
      hits: {
        chunk_id: number;
        doc_id: number;
        scope: string;
        title: string;
        doc_kind: string;
        chunk_index: number;
        content: string;
        similarity: number;
      }[];
    }>(`/enterprise/knowledge/search?q=${encodeURIComponent(q)}&task_id=${encodeURIComponent(String(taskId ?? 0))}&limit=${limit}`),
  findingKillChain: (findingId: string | number) =>
    get<{
      ok: boolean;
      finding_id: number;
      auto_synthesized: boolean;
      steps: {
        id?: number;
        finding_id?: number;
        step_index: number;
        phase: string;
        title: string;
        action_desc: string;
        expected_outcome: string;
        observed_outcome: string;
        traffic_snapshot_id?: string;
        screenshot_caption?: string;
        http_method?: string;
        http_status?: number;
        http_resp_len?: number;
        http_url?: string;
        http_req_head?: string;
        http_resp_head?: string;
      }[];
      enrichment: {
        finding_id: number;
        cvss_vector: string;
        cvss_score: number;
        cwe: string;
        owasp: string;
        impact_summary: string;
        remediation_plan: string;
        kill_chain_summary: string;
        enriched_by: string;
        updated_at: string;
      } | null;
    }>(`/enterprise/findings/${encodeURIComponent(String(findingId))}/kill-chain`),
  enrichFindingKillChain: (findingId: string | number) =>
    post<{
      ok: boolean;
      finding_id: number;
      steps: {
        step_index: number;
        phase: string;
        title: string;
        action_desc: string;
        expected_outcome: string;
        observed_outcome: string;
        traffic_snapshot_id?: string;
        screenshot_caption?: string;
        http_method?: string;
        http_status?: number;
        http_resp_len?: number;
        http_url?: string;
        http_req_head?: string;
        http_resp_head?: string;
      }[];
      enrichment: {
        finding_id: number;
        cvss_vector: string;
        cvss_score: number;
        cwe: string;
        owasp: string;
        impact_summary: string;
        remediation_plan: string;
        kill_chain_summary: string;
        enriched_by: string;
        updated_at: string;
      } | null;
    }>(`/enterprise/findings/${encodeURIComponent(String(findingId))}/enrich`, {}),
  testEgressProxy: (proxyUrl?: string) =>
    post<{
      ok: boolean;
      proxy_configured: boolean;
      proxy_url?: string;
      direct_ip: string;
      direct_latency_ms: number;
      direct_error?: string;
      proxy_ip: string;
      proxy_latency_ms: number;
      proxy_error?: string;
      masked_ip_changed: boolean;
    }>("/enterprise/egress-proxy/test", { proxy_url: proxyUrl ?? "" }),
  getTaskEgressPolicy: (taskId: string | number) =>
    get<{
      ok: boolean;
      policy: { task_id: number; egress_mode: "global_proxy" | "direct"; custom_proxy_url: string };
      global_proxy: string;
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/egress-proxy`),
  setTaskEgressPolicy: (taskId: string | number, egressMode: "global_proxy" | "direct", customProxyUrl = "") =>
    post<{
      ok: boolean;
      policy: { task_id: number; egress_mode: "global_proxy" | "direct"; custom_proxy_url: string };
    }>(`/enterprise/tasks/${encodeURIComponent(String(taskId))}/egress-proxy`, {
      egress_mode: egressMode,
      custom_proxy_url: customProxyUrl,
    }),
  recordFpFeedback: async (body: {
    finding_id?: string;
    task_id?: number;
    label: string;
    title?: string;
    vuln_class?: string;
    summary?: string;
    evidence?: string;
    note?: string;
  }) => {
    const r = await fetch("/model-studio-api/web-intel/fp-feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json() as Promise<{ ok: boolean; recorded_as: string; total_feedback: number; total_fp: number; total_tp: number }>;
  },
  getTaskAuthYaml: async (taskId: string | number) => {
    const r = await fetch(`/model-studio-api/web-intel/auth?task_id=${encodeURIComponent(String(taskId))}`, {
      cache: "no-store",
    });
    if (!r.ok) throw new Error(`Auth YAML fetch failed: ${r.status}`);
    return r.json() as Promise<{
      ok: boolean;
      configured: boolean;
      task_id: number;
      yaml: string;
      parsed: {
        mode: string;
        domain: string;
        login_url: string;
        username: string;
        has_bearer: boolean;
        has_password: boolean;
        has_totp: boolean;
        notes: string;
      } | null;
      totp: { ok: boolean; code?: string; remaining_seconds?: number; period?: number; error?: string } | null;
      updated_at?: string;
      templates?: { bearer: string; login_totp: string };
    }>;
  },
  saveTaskAuthYaml: async (taskId: string | number, yaml: string) => {
    const r = await fetch("/model-studio-api/web-intel/auth/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, yaml }),
    });
    const data = await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
    if (!r.ok || !data.ok) throw new Error(data.error || `Save auth YAML failed (${r.status})`);
    return data;
  },
  deleteTaskAuthYaml: async (taskId: string | number) => {
    const r = await fetch("/model-studio-api/web-intel/auth/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0 }),
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  generateTaskTotp: async (taskId: string | number, secret?: string) => {
    const r = await fetch("/model-studio-api/web-intel/auth/totp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: Number(taskId) || 0, secret: secret ?? "" }),
    });
    return r.json() as Promise<{ ok: boolean; code?: string; remaining_seconds?: number; period?: number; error?: string }>;
  },
  enterpriseEnrichCves: async (cves: string[], vexByCve?: Record<string, { status: string; justification: string }>) => {
    const r = await fetch("/model-studio-api/reports/enrich-cve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cves, vex_by_cve: vexByCve ?? {} }),
      cache: "no-store",
    });
    if (!r.ok) throw new Error(`CVE enrich failed: ${r.status}`);
    return r.json() as Promise<{
      ok: boolean;
      items: {
        cve: string;
        epss: number | null;
        epss_pct: number | null;
        epss_percentile: number | null;
        in_cisa_kev: boolean;
        kev_due_date: string;
        cvss: number | null;
        cwe: string;
        vex_status: string;
        vex_justification: string;
        risk_priority: string;
      }[];
    }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // test with the profile's real streaming mode so "streaming works, non-streaming does not" never leaks into conversations
    session_header_key = "", // non-empty = the test request also carries this custom session header (value is a one-off session id)
    user_agent = "", // non-empty = the test overrides the User-Agent header with this value
    skip_ssl_verify?: boolean, // true = skip TLS cert verification (-k) for self-signed endpoints
  ) =>
    // reply = the model's actual reply (truncated); the backend marks a profile that replies with nothing as failed
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
      user_agent,
      skip_ssl_verify,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(not sent)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(not sent)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // pool order position; higher is used first
    pool_exclude?: boolean; // true = not a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // output cap per reply; 0 = not sent, the server default decides
    max_tokens_field?: string; // ""=max_tokens (default) | "max_completion_tokens" (openai format only)
    session_header_key?: string; // non-empty = send this HTTP header on every request, value = the current session id; "" = not sent
    user_agent?: string; // non-empty = override the User-Agent header on every request; "" = keep the default UA
    skip_ssl_verify?: boolean; // true = skip TLS cert verification (-k) for self-signed endpoints
    retry?: LLMRetryOverride; // this profile's retry override; all zeros = follow the global retry policy
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // The pool chain's actual order + each profile's breaker state.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the breaker so the next call retries this profile immediately; no id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (count + interval for each of the five layers). All zeros = built-in defaults everywhere.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (
    provider: string,
    base_url: string,
    api_key: string,
    proxy = "",
    profile_id?: number,
    skip_ssl_verify?: boolean,
  ) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
      skip_ssl_verify,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  forkConversation: (id: number, up_to_seq?: number, title?: string) =>
    post<Conversation>(`/conversations/${id}/fork`, {
      ...(up_to_seq && up_to_seq > 0 ? { up_to_seq } : {}),
      ...(title ? { title } : {}),
    }),
  deleteConversationTurns: (id: number, turn_seqs: number[]) =>
    post<{ deleted_turns: number; remaining_turns: number }>(`/conversations/${id}/messages/delete-turns`, {
      turn_seqs,
    }),
  rewindConversation: (id: number, from_seq: number) =>
    post<{ ok: boolean; remaining_turns: number; removed_turns: number; restored_body: string }>(
      `/conversations/${id}/rewind`,
      { from_seq },
    ),
  searchConversationMessages: (id: number, q: string, limit = 80) =>
    get<{ hits: ConversationSearchHit[] }>(
      `/conversations/${id}/search?q=${encodeURIComponent(q)}&limit=${limit}`,
    ).then((r) => arr(r.hits)),
  conversationTurns: (id: number) =>
    get<{ turns: ConversationTurnSummary[] }>(`/conversations/${id}/turns`).then((r) => arr(r.turns)),
  exportConversation: (id: number) => get<ConversationExportResponse>(`/conversations/${id}/export`),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  conversationStreamUrl: (id: number) => sseUrl(`/api/conversations/${id}/stream`),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  conversationLinks: (id: number, live = false) =>
    get<{ links: ConversationLink[] }>(`/conversations/${id}/links${live ? "?live=1" : ""}`).then((r) => arr(r.links)),
  syncConversationPipeline: (id: number) => post<ConversationPipelineSyncResponse>(`/conversations/${id}/sync`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Wrap-up prompt (the settlement prompt for timeout/step exhaustion); an empty prompt
  // clears the override and uses the built-in default; omitting max_turns leaves it untouched, passing 0 uses the built-in default turn count
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up prompt (worker/planner only); an empty prompt clears the override and uses the built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agents only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number = bound; null = unbound (follow task/global); omitted = untouched
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- asset sync (ScopeSentry data source) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
      findings_synced?: number;
      task_assets_linked?: number;
    }>("/sync/scopesentry/sync", body),
  syncUnified: () =>
    post<{
      ok: boolean;
      synced: Record<string, number>;
      companies: string[] | null;
      findings_synced: number;
      warnings: string[] | null;
    }>("/sync/unified", {}),

  // ---- shared cross-mode workspace context (/ai <-> /chat <-> /function/tasks) ----
  sharedContext: () => get<SharedContextResponse>("/shared-context"),
  setSharedContext: (body: {
    task_id?: number;
    conversation_id?: number;
    target?: string;
    workspace_path?: string;
    scan_mode?: string;
    scan_engine?: "chat" | "quick" | "deep";
    quick_gates?: string[];
    bundle_id?: number;
    compliance_template?: string;
    compliance_categories?: string[];
    source?: string;
  }) => put<SharedContextResponse>("/shared-context", body),
  ensureTaskChat: (taskId: number | string, agentKey = "pentest") =>
    post<{ ok: boolean; task_id: number; conversation_id: number; created: boolean }>(
      "/shared-context/ensure-chat",
      { task_id: Number(taskId), agent_key: agentKey },
    ),

  // ---- skills (file system) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. already exists / missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(artexPath(`/skills/upload${overwrite ? "?overwrite=true" : ""}`), {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed (${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules (asset interception: global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch(artexPath("/intercept/tool-config"), {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch(artexPath("/intercept/tool-config"), {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (model fallback approval, global config) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Per-tool call counts; reuses the list's task/q filters and stats the whole result set, not the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Token usage of this task aggregated per model (from the always-on llm_usage metering
  // ledger, exact per call, covering per-agent bindings / pooling / interrupted spend).
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- Local LLM gateway auto-discovery (ARTEX-Ultra) ----
  localGateways: () => get<{ gateways: LocalGateway[] }>("/llm/gateways").then((r) => arr(r.gateways)),

  // ---- RBAC security users (admin only) ----
  securityUsers: () => get<{ users: SecurityUser[]; roles: SecurityRole[]; builtin: string }>("/v1/security/users"),
  createSecurityUser: (input: { username: string; password: string; role: SecurityRole }) =>
    post<SecurityUser>("/v1/security/users", input),
  updateSecurityUser: (id: number, input: { role: SecurityRole; enabled: boolean }) =>
    patch<SecurityUser>(`/v1/security/users/${id}`, input),
  resetSecurityUserPassword: (id: number, password: string) =>
    post<{ ok: boolean }>(`/v1/security/users/${id}/password`, { password }),
  deleteSecurityUser: (id: number) => del<{ deleted: number }>(`/v1/security/users/${id}`),

  // ---- Security Evolution & Threat Intelligence (Phases 1-6) ----
  securitySources: () => get<{ sources: SecuritySource[] }>("/v1/security/sources").then((r) => arr(r.sources)),
  createSecuritySource: (input: {
    name: string;
    source_type: SecuritySource["source_type"];
    source_uri?: string;
    license?: string;
    license_url?: string;
    trust_level?: SecuritySource["trust_level"];
    enabled?: boolean;
    notes?: string;
    default_format?: SecuritySource["default_format"];
    sync_interval_seconds?: number;
    auth_token?: string;
  }) => post<SecuritySource>("/v1/security/sources", input),
  setSecuritySourceEnabled: (id: number, enabled: boolean) =>
    post<SecuritySource>(`/v1/security/sources/${id}/enabled`, { enabled }),
  updateSecuritySourceSchedule: (
    id: number,
    input: { sync_interval_seconds: number; default_format: SecuritySource["default_format"]; auth_token?: string },
  ) => post<SecuritySource>(`/v1/security/sources/${id}/schedule`, input),
  discoverTaxiiCollections: (base_url: string, auth_token?: string) =>
    post<{ collections: TaxiiCollection[] }>("/v1/security/taxii/discover", { base_url, auth_token: auth_token ?? "" }),
  securitySyncRuns: (id: number) =>
    get<{ runs: SourceSyncRun[] }>(`/v1/security/sources/${id}/sync-runs`).then((r) => arr(r.runs)),
  securitySyncSource: (id: number, documents: string[] = []) =>
    post<{ run_id: number; status: string; format?: string; imported: number; rejected: number; error?: string }>(
      `/v1/security/sources/${id}/sync`,
      { documents },
    ),
  securityImports: (status?: RuleImport["status"]) => {
    const q = status ? `?status=${status}` : "";
    return get<{ imports: RuleImport[] }>(`/v1/security/imports${q}`).then((r) => arr(r.imports));
  },
  securityImportRule: (content: string, sourceId?: number | null, format: "sigma" | "yara" | "suricata" = "sigma") =>
    post<{ import: RuleImport; imports?: RuleImport[]; duplicate: boolean; rejected?: number }>(
      "/v1/security/rules/import",
      {
        content,
        source_id: sourceId ?? null,
        format,
      },
    ),
  securityImportStix: (content: string, sourceId?: number | null) =>
    post<StixImportResult>("/v1/security/stix/import", { content, source_id: sourceId ?? null }),
  securityPromoteImport: (id: number, changelog?: string) =>
    post<{ rule: DetectionRule; version: number }>(`/v1/security/imports/${id}/promote`, {
      changelog: changelog ?? "",
    }),
  securityRejectImport: (id: number, reason: string) =>
    post<{ rejected: number }>(`/v1/security/imports/${id}/reject`, { reason }),
  securityRules: (status?: RuleStatus) => {
    const q = status ? `?status=${status}` : "";
    return get<{ rules: DetectionRule[] }>(`/v1/security/rules${q}`).then((r) => arr(r.rules));
  },
  securityRule: (id: number) => get<{ rule: DetectionRule; versions: RuleVersion[] }>(`/v1/security/rules/${id}`),
  securityRuleVersion: (id: number, version: number) =>
    get<RuleVersion>(`/v1/security/rules/${id}/versions/${version}`),
  securityTransitionRule: (id: number, status: RuleStatus) =>
    post<DetectionRule>(`/v1/security/rules/${id}/transition`, { status }),
  securityRollbackRule: (id: number, version: number) =>
    post<DetectionRule>(`/v1/security/rules/${id}/rollback`, { version }),
  securityIndicators: (type?: ThreatIndicator["type"]) => {
    const q = type ? `?type=${type}` : "";
    return get<{ indicators: ThreatIndicator[] }>(`/v1/security/indicators${q}`).then((r) => arr(r.indicators));
  },
  securityRuntimePolicy: () => get<RuntimePolicy>("/v1/security/policy"),
  setSecurityRuntimePolicy: (policy: RuntimePolicy) => put<RuntimePolicy>("/v1/security/policy", policy),
  securityEmergencyStop: (stop: boolean, reason = "") =>
    post<{ emergency_stop: boolean; paused_tasks: number; session_epoch: number }>("/v1/security/emergency-stop", {
      stop,
      reason,
    }),
  securityDecisions: (opts?: { task?: string; minRisk?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    if (opts?.minRisk) sp.set("min_risk", opts.minRisk);
    if (opts?.limit) sp.set("limit", String(opts.limit));
    const q = sp.toString();
    return get<{ decisions: PolicyDecision[] }>(`/v1/security/decisions${q ? `?${q}` : ""}`).then((r) =>
      arr(r.decisions),
    );
  },
  securityDecisionSummary: () => get<PolicyDecisionSummary>("/v1/security/decisions/summary"),
  securityEvents: (opts?: { task?: string; trace?: string; type?: string; minSeverity?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    if (opts?.trace) sp.set("trace", opts.trace);
    if (opts?.type) sp.set("type", opts.type);
    if (opts?.minSeverity) sp.set("min_severity", opts.minSeverity);
    if (opts?.limit) sp.set("limit", String(opts.limit));
    const q = sp.toString();
    return get<{ events: SecurityEvent[] }>(`/v1/security/events${q ? `?${q}` : ""}`).then((r) => arr(r.events));
  },
  securityTaskTimeline: (taskId: string) =>
    get<{ task_id: string; events: SecurityEvent[] }>(`/v1/security/tasks/${encodeURIComponent(taskId)}/timeline`).then(
      (r) => arr(r.events),
    ),
  securityVerifyChain: () => get<ChainVerification>("/v1/security/events/verify"),
  securityAuditHealth: () => get<AuditHealth>("/v1/security/events/health"),
  securityLabScenarios: () =>
    get<{ scenarios: LabScenario[] }>("/v1/security/lab/scenarios").then((r) => arr(r.scenarios)),
  securityLabRuns: (scenarioId?: number) =>
    get<{ runs: LabRun[] }>(`/v1/security/lab/runs${scenarioId ? `?scenario=${scenarioId}` : ""}`).then((r) =>
      arr(r.runs),
    ),
  securityLabRunAll: () => post<{ pass: number; fail: number; runs: LabRun[] }>("/v1/security/lab/run-all"),
  securityLabRunScenario: (id: number) => post<LabRun>(`/v1/security/lab/scenarios/${id}/run`),
  securityLabSetEnabled: (id: number, enabled: boolean) =>
    post<LabScenario>(`/v1/security/lab/scenarios/${id}/enabled`, { enabled }),
  securityLabSummary: () => get<LabSummary>("/v1/security/lab/summary"),
  securityValidationPlans: () =>
    get<{ plans: ValidationPlan[] }>("/v1/security/validation/plans").then((r) => arr(r.plans)),
  securityValidationRuns: (planId: number) =>
    get<{ runs: ValidationRun[] }>(`/v1/security/validation/plans/${planId}/runs`).then((r) => arr(r.runs)),
  securityValidationReport: (runId: number) => get<ValidationReport>(`/v1/security/validation/runs/${runId}/report`),
  securityApproveValidationPlan: (id: number) => post<ValidationPlan>(`/v1/security/validation/plans/${id}/approve`),
  securityStartValidationRun: (id: number) => post<ValidationRun>(`/v1/security/validation/plans/${id}/run`),
  securityFindings: (status?: string) =>
    get<{ findings: SecurityFinding[] }>(`/v1/security/findings${status ? `?status=${status}` : ""}`).then((r) =>
      arr(r.findings),
    ),
  securityFindingsFromValidation: (runId: number) =>
    post<{ findings: SecurityFinding[] }>(`/v1/security/findings/from-validation/${runId}`),
  securityProposals: () =>
    get<{ proposals: UpgradeProposal[] }>("/v1/security/proposals").then((r) => arr(r.proposals)),
  securityDecideProposal: (id: number, approve: boolean) =>
    post<UpgradeProposal>(`/v1/security/proposals/${id}/${approve ? "approve" : "reject"}`),
  securityReleases: () => get<{ releases: ReleasePackage[] }>("/v1/security/releases").then((r) => arr(r.releases)),
  securityCreateRelease: (proposalId: number) =>
    post<ReleasePackage>("/v1/security/releases", { proposal_id: proposalId }),
  securityReleaseKey: () => get<ReleaseKeyStatus>("/v1/security/release-key"),
  securityRotateReleaseKey: () => post<ReleaseKeyStatus>("/v1/security/release-key/rotate"),
  securityVerifyRelease: (id: number) => get<{ valid: boolean; reason?: string }>(`/v1/security/releases/${id}/verify`),
  securityProposalGate: (id: number) =>
    get<{ gate: RegressionGate | null }>(`/v1/security/proposals/${id}/gate`).then((r) => r.gate),
  securityRunProposalGate: (id: number) => post<RegressionGate>(`/v1/security/proposals/${id}/gate`),
  securityReleaseDiff: (id: number) => get<ReleaseDiff>(`/v1/security/releases/${id}/diff`),
  securityReleasePackageUrl: (id: number) => artexPath(`/v1/security/releases/${id}/package`),
  securityRollbackRelease: (id: number) =>
    post<{ rolled_back: ReleasePackage; current: ReleasePackage | null }>(`/v1/security/releases/${id}/rollback`),
  securityEventsExportUrl: (opts?: { task?: string; format?: "jsonl" | "csv" }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    sp.set("format", opts?.format ?? "jsonl");
    return artexPath(`/v1/security/events/export?${sp}`);
  },
  securityImportIndicators: (
    indicators: { type: ThreatIndicator["type"]; value: string; confidence?: number }[],
    sourceId?: number | null,
  ) =>
    post<{ imported: number }>("/v1/security/indicators/import", {
      indicators,
      source_id: sourceId ?? null,
    }),

  // ---- Computer Use (Interactive Sandboxed Browser + Host macOS Desktop Bridge) ----
  computerUseStatus: () => get<ComputerUseStatus>("/computer-use/status"),
  updateComputerUseSettings: (patch: Partial<ComputerUseSettings>) =>
    put<{ ok: boolean; settings: ComputerUseSettings }>("/computer-use/settings", patch),
  computerUseRequestHostPermission: (kind: "screen" | "input" | "recheck") =>
    post<{ ok: boolean; restarting?: boolean; permissions?: { screen: boolean | null; input: boolean | null } }>(
      `/computer-use/host/permissions/${kind}`,
    ),
  computerUseSessionState: (sessionKey: string, mode?: "browser" | "host") =>
    get<ComputerUseSessionState>(
      `/computer-use/session/${encodeURIComponent(sessionKey)}/state${mode ? `?mode=${mode}` : ""}`,
    ),
  computerUseFetchScreenshot: async (
    sessionKey: string,
    mode?: "browser" | "host",
    fresh = false,
    display?: number,
  ): Promise<Blob | null> => {
    const sp = new URLSearchParams();
    if (mode) sp.set("mode", mode);
    if (fresh) sp.set("fresh", "1");
    if (display && display > 0) sp.set("display", String(display));
    const q = sp.toString();
    const token = getToken();
    const r = await fetch(
      artexPath(`/computer-use/session/${encodeURIComponent(sessionKey)}/screenshot${q ? `?${q}` : ""}`),
      {
        cache: "no-store",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      },
    );
    if (r.status === 204 || !r.ok) return null;
    return await r.blob();
  },
  computerUseInteract: (sessionKey: string, body: Record<string, unknown>) =>
    post<Record<string, unknown>>(`/computer-use/session/${encodeURIComponent(sessionKey)}/interact`, body),
  computerUseStop: (sessionKey: string, close = false) =>
    post<{ ok: boolean; paused: boolean; closed: boolean }>(
      `/computer-use/session/${encodeURIComponent(sessionKey)}/stop`,
      { close },
    ),
};
